#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Self-test for speech v2 wire contract, SPCH v1 worker pool, real relay
allowance bounds, operational-visibility non-derivability, default production
staging parity, and opt-in appliance staging (stdlib + repo venv only; zero
hardware required)."""

from __future__ import annotations

import ast
import gc
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import io
import json
import logging
import os
import queue
from pathlib import Path
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import weakref
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "appliance"))

from OpenSSL import SSL  # noqa: E402

import allowance as allowance_mod  # noqa: E402
import asr_shim  # noqa: E402
import asr_shim_v2  # noqa: E402
import ratls_gateway  # noqa: E402
import speech_v2_gateway_patch  # noqa: E402
import speech_v2_wire  # noqa: E402
import spp_appliance  # noqa: E402
from spp_image_sbom import generate_image_sbom  # noqa: E402
from spp_image_sbom_check import check_image_sbom  # noqa: E402
from strict_wav import CANONICAL_SAMPLE_RATE, build_canonical_wav  # noqa: E402

BOUNDARY = "solstone-v2-selftest-boundary"
FIXTURE_PATH = ROOT / "test" / "fixtures" / "speech-v2-golden-wire.json"
GOLDEN_FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
GOLDEN_TELUGU_EXCHANGE = GOLDEN_FIXTURE["golden_exchanges"]["telugu_decode_success"]
GOLDEN_SILENCE_EXCHANGE = GOLDEN_FIXTURE["golden_exchanges"]["silence_window_success"]
GOLDEN_TELUGU_F32LE_EXCHANGE = GOLDEN_FIXTURE["golden_exchanges"]["telugu_decode_f32le_success"]

# Baseline production appliance staging invariants (pinned against reviewed baseline).
BASELINE_RUNTIME_SOURCE = (
    "LICENSE",
    "allowance.py",
    "asr_shim.py",
    "channel_lease.py",
    "lockdown_check.py",
    "ratls_collector.py",
    "ratls_contract.py",
    "fleet_usage.py",
    "spp_health_push.py",
    "health-push-contract.json",
    "ratls_gateway.py",
    "ratls_status_proofs.py",
    "status-proofs-contract.json",
    "status-collateral/",
    "roots/amd/",
    "strict_wav.py",
    "usage_tally.py",
    "verifier.py",
)
BASELINE_UNIT_GATEWAY_PROD_SHA256 = (
    "bd66eb72ec27cb37e97ce1b5e4afc0b93b653fe6383f0974b3e3ca62f137d50d"
)
BASELINE_UNIT_ASR_PROD_SHA256 = (
    "4e219bb19b2d4186540f57260c173012486866df5ee35d8e7a77f8aa5140c68d"
)
BASELINE_SMOKE_BASE = (
    "bwrap",
    "--ro-bind",
    "/tmp/fake-tree",
    "/",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
    "--tmpfs",
    "/run",
    "--tmpfs",
    "/tmp",
    "--unshare-net",
    "--die-with-parent",
    "--chdir",
    "/run",
    "--",
    "/usr/bin/env",
    "-i",
    "PATH=/usr/bin:/bin",
    "HOME=/run",
    "TMPDIR=/tmp",
    "PYTHONNOUSERSITE=1",
    "PYTHONDONTWRITEBYTECODE=1",
    "HF_HUB_OFFLINE=1",
    "TRANSFORMERS_OFFLINE=1",
)
BASELINE_SMOKE_TAILS = (
    (
        "PYTHONPATH=/opt/asr-site-packages:/opt/conf-proc",
        "LD_LIBRARY_PATH=/opt/asr-libs",
        "/opt/asr-root/usr/bin/python3.10",
        "-c",
        "import _decimal, lhotse, nemo.collections.asr, asr_shim",
    ),
    (
        "PYTHONPATH=/opt/conf-proc:/opt/spp/pydeps",
        "/usr/bin/python3",
        "-c",
        "import OpenSSL, cryptography, ratls_gateway, ratls_status_proofs; ratls_status_proofs.Collateral()",
    ),
    (
        "PYTHONPATH=/opt/spp/collector-site",
        "SPP_NVIDIA_VERIFIER_SRC=/opt/spp/collector-site",
        "/usr/bin/python3",
        "-c",
        "import sys; sys.path.insert(0, '/opt/conf-proc'); import ratls_collector as c; c._vendor_import(); c._amd_verifier()",
    ),
    (
        "USER=root",
        "XDG_CACHE_HOME=/run/.cache",
        "HF_HOME=/run/hf",
        "TORCHINDUCTOR_CACHE_DIR=/run/inductor",
        "TRITON_CACHE_DIR=/run/triton",
        "OUTLINES_CACHE_DIR=/run/outlines",
        "/usr/bin/python3",
        "-c",
        "import sglang.launch_server",
    ),
)

FAKE_WORKER_BODY = r'''
import hashlib
import json
import os
import struct
import sys
import time

MAGIC = b"SPCH"
VERSION = 1
KIND_OPEN = 1
KIND_READY = 2
KIND_DECODE = 3
KIND_DECODE_RESP = 4
KIND_CLOSE = 5
KIND_CLOSE_ACK = 6
KIND_ERROR = 255


def read_exact(stream, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_frame(stream):
    prefix = read_exact(stream, 12)
    if prefix is None:
        return None
    magic, version, kind, hdr_len = struct.unpack(">4sHHI", prefix)
    if magic != MAGIC or version != VERSION:
        sys.exit(2)
    hdr = json.loads(read_exact(stream, hdr_len).decode("utf-8"))
    (body_len,) = struct.unpack(">I", read_exact(stream, 4))
    body = read_exact(stream, body_len) if body_len else b""
    return kind, hdr, body


def write_frame(stream, kind, hdr, body=b""):
    hdr_bytes = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack(">4sHHI", MAGIC, VERSION, kind, len(hdr_bytes)))
    stream.write(hdr_bytes)
    stream.write(struct.pack(">I", len(body)))
    if body:
        stream.write(body)
    stream.flush()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    if len(sys.argv) != 1:
        sys.exit(11)
    if os.environ.get("ORT_DISABLE_TELEMETRY") != "1":
        sys.exit(12)
    if "PATH" in os.environ or "LD_LIBRARY_PATH" in os.environ:
        sys.exit(13)

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    worker_dir = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(worker_dir, "worker_pids.log"), "a", encoding="utf-8") as pid_log:
        pid_log.write(f"{os.getpid()}\n")
    ctrl_path = os.path.join(worker_dir, "control.json")
    ctrl = json.loads(open(ctrl_path, "r", encoding="utf-8").read())

    if ctrl.get("mode") == "hang_open":
        time.sleep(30)
        return 0

    worker_sha = sha256_file(os.path.abspath(__file__))
    ort_sha = sha256_file(os.path.join(worker_dir, ctrl["ort_filename"]))

    frame = read_frame(stdin)
    if frame is None:
        return 0
    kind, hdr, _ = frame
    if kind != KIND_OPEN:
        write_frame(stdout, KIND_ERROR, {"code": "not_ready", "retryable": False, "message": "not open"})
        return 1

    # Strictly mirror Rust OpenRequest (#[serde(deny_unknown_fields)] + skip_serializing_if = Option::is_none).
    req_keys = {
        "protocol_version",
        "helper_protocol",
        "profile_id",
        "adapter",
        "generation_dir",
        "members",
        "num_threads",
        "sample_rate",
        "max_window_samples",
    }
    opt_keys = {"generation_id", "expected_vocab_size", "expected_subsampling_factor"}
    hdr_keys = set(hdr.keys())
    if not req_keys.issubset(hdr_keys) or not hdr_keys.issubset(req_keys | opt_keys):
        write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "open keys invalid"})
        return 1
    for opt in opt_keys:
        if opt in hdr and hdr[opt] is None:
            write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "null optional key"})
            return 1
    adapter = hdr["adapter"]
    roles = [m["role"] for m in hdr["members"]]
    if len(roles) != len(set(roles)):
        write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "duplicate open role"})
        return 1
    role_set = set(roles)
    if adapter == "sherpa-nemo-ctc-v1":
        if role_set != {"graph", "external_weights", "tokens"}:
            write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "bad ctc roles"})
            return 1
    elif adapter in ("sherpa-nemo-transducer-v1", "sherpa-zipformer-transducer-v1"):
        req_t = {"encoder_graph", "decoder_graph", "joiner_graph", "tokens"}
        if not req_t.issubset(role_set) or not role_set.issubset(req_t | {"external_weights"}):
            write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "bad transducer roles"})
            return 1
    else:
        write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "bad adapter"})
        return 1

    profile_id = hdr["profile_id"]
    prof_ctrl = dict(ctrl)
    prof_ctrl.update(ctrl.get("profiles", {}).get(profile_id, {}))
    open_mode = prof_ctrl.get("mode", "normal")
    if open_mode == "hang_open":
        time.sleep(30)
        return 0
    if open_mode == "reject_open":
        write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "rejected open"})
        return 1

    member_digests = list(hdr["members"])
    if open_mode == "dup_member_digests":
        member_digests.append(dict(hdr["members"][0]))
    helper_protocol = "speech-worker-v2" if open_mode == "bad_helper_protocol" else "speech-worker-v1"

    ready = {
        "protocol_version": 1,
        "helper_protocol": helper_protocol,
        "profile_id": profile_id,
        "adapter": adapter,
        "worker_version": "1.0.0-test",
        "worker_sha256": worker_sha,
        "sherpa_version": "2.0.3",
        "ort_version": "1.31.0",
        "ort_sha256": ort_sha,
        "provider": "cpu",
        "telemetry_disabled": True,
        "threads": hdr["num_threads"],
        "sample_rate": hdr["sample_rate"],
        "max_window_samples": hdr["max_window_samples"],
        "max_output_bytes": 4 * 1024 * 1024,
        "member_digests": member_digests,
        "pid": os.getpid(),
    }
    write_frame(stdout, KIND_READY, ready)

    tone_f32_sha = ctrl["tone_f32_sha256"]
    silence_f32_sha = ctrl["silence_f32_sha256"]
    golden_payload = ctrl["golden_payload"]

    while True:
        ctrl = json.loads(open(ctrl_path, "r", encoding="utf-8").read())
        prof_ctrl = dict(ctrl)
        prof_ctrl.update(ctrl.get("profiles", {}).get(profile_id, {}))
        mode = prof_ctrl.get("mode", "normal")
        if mode == "hang_stdin_after_open":
            time.sleep(30)
            return 0

        frame = read_frame(stdin)
        if frame is None:
            return 0
        kind, hdr, body = frame
        if kind == KIND_CLOSE:
            write_frame(stdout, KIND_CLOSE_ACK, {})
            return 0
        if kind != KIND_DECODE:
            write_frame(stdout, KIND_ERROR, {"code": "bad_request", "retryable": False, "message": "unexpected kind"})
            return 1

        ctrl = json.loads(open(ctrl_path, "r", encoding="utf-8").read())
        prof_ctrl = dict(ctrl)
        prof_ctrl.update(ctrl.get("profiles", {}).get(profile_id, {}))
        mode = prof_ctrl.get("mode", "normal")
        gate_entered = prof_ctrl.get("gate_entered_file")
        gate_release = prof_ctrl.get("gate_release_file")
        if gate_entered:
            with open(gate_entered, "a", encoding="utf-8") as gf:
                gf.write(f"{hdr['request_id']}\n")
                gf.flush()
        if gate_release:
            gate_deadline = time.monotonic() + 15.0
            while not os.path.exists(gate_release) and time.monotonic() < gate_deadline:
                time.sleep(0.01)
        delay_s = float(prof_ctrl.get("delay_s", 0.0))
        if delay_s > 0:
            time.sleep(delay_s)

        if mode == "hang_decode":
            time.sleep(30)
            return 0
        if mode == "crash_decode":
            sys.exit(9)
        if mode == "bad_smoke_payload":
            bad_payload = {"precision": "word_interval", "text": "broken", "fragments": []}
            resp_hdr = {
                "request_id": hdr["request_id"],
                "profile_id": hdr["profile_id"],
                "audio_sha256": hashlib.sha256(body).hexdigest(),
                "samples_len": hdr["samples_len"],
                "elapsed_ms": 1,
            }
            write_frame(stdout, KIND_DECODE_RESP, resp_hdr, json.dumps(bad_payload).encode("utf-8"))
            continue
        if mode == "bad_resp_header_sha":
            bad_hdr = {
                "request_id": hdr["request_id"],
                "profile_id": hdr["profile_id"],
                "audio_sha256": "0" * 64,
                "samples_len": hdr["samples_len"],
                "elapsed_ms": 1,
            }
            payload = {"precision": "token_onset", "text": "", "fragments": []}
            write_frame(stdout, KIND_DECODE_RESP, bad_hdr, json.dumps(payload).encode("utf-8"))
            continue

        actual_sha = hashlib.sha256(body).hexdigest()
        if actual_sha != hdr["audio_sha256"]:
            write_frame(
                stdout,
                KIND_ERROR,
                {"request_id": hdr["request_id"], "code": "bad_request", "retryable": False, "message": "sha mismatch"},
            )
            return 1
        dump_audio_path = prof_ctrl.get("dump_last_audio_path")
        if dump_audio_path:
            with open(dump_audio_path, "wb") as df:
                df.write(body)

        if actual_sha == tone_f32_sha:
            # Mirror skip_serializing_if = "Option::is_none" by omitting null confidence
            # on SPCH v1; speech_v2_wire normalizes to null on HTTP v2.
            payload = {
                "precision": golden_payload["precision"],
                "text": golden_payload["text"],
                "fragments": [
                    {k: v for k, v in frag.items() if not (k == "confidence" and v is None)}
                    for frag in golden_payload["fragments"]
                ],
            }
        elif actual_sha == silence_f32_sha or all(b == 0 for b in body):
            payload = {"precision": "token_onset", "text": "", "fragments": []}
        else:
            payload = {
                "precision": "token_onset",
                "text": "ఈ దృశ్యాలు",
                "fragments": [
                    {"join": " ఈ", "start_sample": 0, "end_sample": 0, "confidence": None},
                    {"join": " ద", "start_sample": 1280, "end_sample": 1280, "confidence": None},
                    {"join": "ృ", "start_sample": 2560, "end_sample": 2560, "confidence": None},
                    {"join": "శ", "start_sample": 3840, "end_sample": 3840, "confidence": None},
                    {"join": "్యా", "start_sample": 5120, "end_sample": 5120, "confidence": None},
                    {"join": "లు", "start_sample": 6400, "end_sample": 6400, "confidence": None},
                ],
            }

        resp_hdr = {
            "request_id": hdr["request_id"],
            "profile_id": hdr["profile_id"],
            "audio_sha256": actual_sha,
            "samples_len": hdr["samples_len"],
            "elapsed_ms": 2,
        }
        write_frame(
            stdout,
            KIND_DECODE_RESP,
            resp_hdr,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )


if __name__ == "__main__":
    raise SystemExit(main())
'''


def golden_tone_pcm() -> bytes:
    return b"".join(struct.pack("<h", ((i * 97) % 2000) - 1000) for i in range(16000))


def golden_silence_pcm() -> bytes:
    return bytes(32000)


def build_v2_multipart(
    meta: dict | bytes,
    audio_bytes: bytes,
    *,
    extra_fields: dict[str, bytes] | None = None,
    filename: str = "audio.wav",
    file_content_type: str = "audio/wav",
) -> bytes:
    meta_bytes = meta if isinstance(meta, bytes) else json.dumps(meta).encode("utf-8")
    parts = [
        (
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="meta"\r\n'
            f"Content-Type: application/json\r\n\r\n"
        ).encode("ascii")
        + meta_bytes
        + b"\r\n",
        (
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: {file_content_type}\r\n\r\n"
        ).encode("ascii")
        + audio_bytes
        + b"\r\n",
    ]
    for name, value in (extra_fields or {}).items():
        parts.append(
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode("ascii")
            + value
            + b"\r\n"
        )
    return b"".join(parts) + f"--{BOUNDARY}--\r\n".encode("ascii")


def make_f32le_meta(
    f32le: bytes,
    *,
    profile_id: str = "indic-600m-ext2-r1-te",
    req_id: str = "0123456789abcdef0123456789abcdef",
    **overrides,
) -> dict:
    meta = {
        "protocol_version": 2,
        "request_id": req_id,
        "profile_id": profile_id,
        "sample_rate": 16000,
        "samples_len": len(f32le) // 4,
        "expected_precision": "token_onset",
        "audio_sha256": hashlib.sha256(f32le).hexdigest(),
        "sample_format": speech_v2_wire.SAMPLE_FORMAT_PCM_F32LE,
    }
    meta.update(overrides)
    return meta


def build_v1_multipart(wav_bytes: bytes) -> bytes:
    return (
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="audio.wav"\r\n'
        f"Content-Type: audio/wav\r\n\r\n"
    ).encode("ascii") + wav_bytes + (
        f'\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name="response_format"\r\n\r\nverbose_json\r\n'
        f"--{BOUNDARY}--\r\n"
    ).encode("ascii")


def make_meta(
    pcm: bytes,
    *,
    profile_id: str = "indic-600m-ext2-r1-te",
    req_id: str = "0123456789abcdef0123456789abcdef",
    **overrides,
) -> dict:
    meta = {
        "protocol_version": 2,
        "request_id": req_id,
        "profile_id": profile_id,
        "sample_rate": 16000,
        "samples_len": len(pcm) // 2,
        "expected_precision": "token_onset",
        "audio_sha256": hashlib.sha256(pcm).hexdigest(),
    }
    meta.update(overrides)
    return meta


def seed_clean_git_repo(repo_dir: Path) -> Path:
    """Create a clean temporary git repo seeded from working-tree runtime files."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    for entry in (*spp_appliance.RUNTIME_SOURCE, *spp_appliance.SPEECH_V2_RUNTIME_SOURCE):
        if entry.endswith("/"):
            src_dir = ROOT / entry.rstrip("/")
            for src_file in sorted(src_dir.rglob("*")):
                if src_file.is_file():
                    rel = src_file.relative_to(ROOT)
                    dst = repo_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_file, dst)
        else:
            src_file = ROOT / entry
            dst = repo_dir / entry
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst)
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_dir),
            "-c",
            "user.email=t@solstone.app",
            "-c",
            "user.name=T",
            "commit",
            "-qm",
            "seed runtime sources",
        ],
        check=True,
    )
    return repo_dir


def build_valid_speech_v2_manifest(root: Path, ws: Path) -> tuple[Path, dict]:
    """Create valid workspace artifacts and a pinned speech-v2 manifest."""
    ws.mkdir(parents=True, exist_ok=True)
    inputs = {
        "w/solstone-speech-worker": b"\x7fELFworker",
        "w/libonnxruntime.so.1.31.0": b"\x7fELFort",
        "w/LICENSE": b"AGPL",
        "w/ORT-LICENSE": b"MIT",
        "m/te.int8.onnx": b"te-graph",
        "m/indic-conformer-600m.int8.weights": b"weights",
        "m/tokens.txt": b"0 <blk>\n",
        "m/NOTICE.txt": b"IndicConformer notice",
    }
    meta_map: dict[str, dict] = {}
    for rel, data in inputs.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        meta_map[rel] = {
            "filename": p.name,
            "path": rel,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    manifest_obj = {
        "schema": "sol-spp-speech-v2-manifest/v1",
        "runtime": {"pool_size": 1, "num_threads": 4, "max_queue": 4},
        "worker": {
            "version": "1.0.0",
            "binary": meta_map["w/solstone-speech-worker"],
            "ort_library": meta_map["w/libonnxruntime.so.1.31.0"],
            "notices": [meta_map["w/LICENSE"], meta_map["w/ORT-LICENSE"]],
        },
        "profiles": {
            "indic-600m-ext2-r1-te": {
                "enabled": True,
                "adapter": "sherpa-nemo-ctc-v1",
                "precision": "token_onset",
                "sample_rate": 16000,
                "max_window_samples": 240000,
                "expected_vocab_size": 5633,
                "expected_subsampling_factor": 8,
                "members": [
                    {"role": "graph", **meta_map["m/te.int8.onnx"]},
                    {"role": "external_weights", **meta_map["m/indic-conformer-600m.int8.weights"]},
                    {"role": "tokens", **meta_map["m/tokens.txt"]},
                ],
                "notice": meta_map["m/NOTICE.txt"],
            }
        },
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_obj), encoding="utf-8")
    return manifest_path, manifest_obj


def stage_opt_in_tree(
    root: Path,
) -> tuple[Path, Path, Path, Path, dict, str, list[dict[str, object]], dict[str, object]]:
    """Stage a complete opt-in rootfs slice (baseline RUNTIME_SOURCE + speech v2)."""
    repo_dir = seed_clean_git_repo(root / "repo")
    ws = root / "ws"
    tree = root / "tree"
    tree.mkdir(parents=True, exist_ok=True)
    manifest_path, manifest_obj = build_valid_speech_v2_manifest(root, ws)

    head_rev = spp_appliance.require_clean_repo(repo_dir)
    before_base = spp_appliance._inventory_files(tree)
    spp_appliance.copy_tracked_source(repo_dir, tree / "opt/conf-proc")
    base_origin: dict[str, object] = {
        "kind": "git",
        "name": "conf-proc",
        "version": head_rev[:12],
        "sha256": "",
        "revision": head_rev,
        "files": sorted(spp_appliance._inventory_files(tree) - before_base),
    }
    cfg_rel, v2_origins, meta = spp_appliance.verify_and_stage_speech_v2(
        tree, manifest_path, ws, repo=repo_dir
    )
    return tree, repo_dir, ws, manifest_path, manifest_obj, cfg_rel, [base_origin, *v2_origins], meta


def load_module_from_path(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _eval_int_expr(node: ast.AST) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return _eval_int_expr(node.left) * _eval_int_expr(node.right)
    raise AssertionError(f"unexpected AST integer expression: {ast.dump(node)}")


def extract_top_level_int_constants(source_text: str, filename: str) -> dict[str, int]:
    tree = ast.parse(source_text, filename=filename, feature_version=(3, 10))
    found: dict[str, int] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            try:
                found[stmt.targets[0].id] = _eval_int_expr(stmt.value)
            except AssertionError:
                pass
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            try:
                found[stmt.target.id] = _eval_int_expr(stmt.value)
            except AssertionError:
                pass
    return found


def write_stub_asr_site_packages(site_dir: Path) -> None:
    """Populate a minimal stub asr-site-packages (nemo/torch/numpy) for subprocess tests."""
    (site_dir / "nemo" / "utils").mkdir(parents=True, exist_ok=True)
    (site_dir / "nemo" / "collections" / "asr").mkdir(parents=True, exist_ok=True)
    (site_dir / "torch").mkdir(parents=True, exist_ok=True)
    (site_dir / "numpy").mkdir(parents=True, exist_ok=True)

    (site_dir / "nemo" / "__init__.py").write_text("", encoding="utf-8")
    (site_dir / "nemo" / "utils" / "__init__.py").write_text(
        "class _Log:\n"
        "    ERROR = 40\n"
        "    def set_verbosity(self, _level):\n"
        "        pass\n"
        "logging = _Log()\n",
        encoding="utf-8",
    )
    (site_dir / "nemo" / "collections" / "__init__.py").write_text("", encoding="utf-8")
    (site_dir / "nemo" / "collections" / "asr" / "__init__.py").write_text(
        "from types import SimpleNamespace\n"
        "class _FakeModel:\n"
        "    def eval(self):\n"
        "        return self\n"
        "    def to(self, _dtype):\n"
        "        return self\n"
        "    def transcribe(self, arrays, timestamps=True, batch_size=1, verbose=False):\n"
        "        return [\n"
        "            SimpleNamespace(\n"
        "                text='parakeet stub.',\n"
        "                timestamp={'word': [{'word': 'parakeet', 'start': 0.0, 'end': 0.5}]},\n"
        "            )\n"
        "            for _ in arrays\n"
        "        ]\n"
        "class _ASRModel:\n"
        "    @staticmethod\n"
        "    def restore_from(restore_path):\n"
        "        return _FakeModel()\n"
        "models = SimpleNamespace(ASRModel=_ASRModel)\n",
        encoding="utf-8",
    )
    (site_dir / "torch" / "__init__.py").write_text("bfloat16 = 'bf16'\n", encoding="utf-8")
    (site_dir / "numpy" / "__init__.py").write_text(
        "float32 = float\n"
        "class _Arr(list):\n"
        "    def astype(self, _dtype):\n"
        "        return self\n"
        "    def __truediv__(self, _divisor):\n"
        "        return self\n"
        "def frombuffer(buf, dtype=None):\n"
        "    return _Arr([0.0] * (len(buf) // 2))\n",
        encoding="utf-8",
    )


class StubV1Transcriber:
    def __init__(self, delay_s: float = 0.0) -> None:
        self.delay_s = delay_s

    def transcribe_batch(self, pcm_batch: list[bytes]) -> list[dict]:
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        out = []
        for pcm in pcm_batch:
            out.append(
                {
                    "text": "parakeet stub.",
                    "duration": len(pcm) / (2 * CANONICAL_SAMPLE_RATE),
                    "words": [{"word": "parakeet", "start": 0.0, "end": 0.5, "conf": None}],
                }
            )
        return out


class FakeV2Environment:
    """Isolated temp fixture with real subprocess fake SPCH v1 worker + co-resident hi file."""

    def __init__(
        self,
        *,
        max_queue: int = 4,
        request_timeout_s: float = 5.0,
        startup_timeout_s: float = 5.0,
        mode: str = "normal",
    ) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-test-")
        self.root = Path(self._tmp.name)
        self.worker_dir = self.root / "worker"
        self.model_dir = self.root / "models" / "indic-600m-ext2-r1-te"
        self.worker_dir.mkdir(parents=True)
        self.model_dir.mkdir(parents=True)

        self.worker_bin = self.worker_dir / "solstone-speech-worker"
        self.worker_bin.write_text(f"#!{sys.executable}\n{FAKE_WORKER_BODY}", encoding="utf-8")
        self.worker_bin.chmod(0o755)
        self.ort_lib = self.worker_dir / "libonnxruntime.so.1.31.0"
        self.ort_lib.write_bytes(b"\x7fELFfake-ort-1.31.0")
        self.ort_lib.chmod(0o644)

        self.control_path = self.worker_dir / "control.json"
        self.pid_log_path = self.worker_dir / "worker_pids.log"
        tone_f32_sha = hashlib.sha256(speech_v2_wire.pcm16le_to_f32le(golden_tone_pcm())).hexdigest()
        silence_f32_sha = hashlib.sha256(speech_v2_wire.pcm16le_to_f32le(golden_silence_pcm())).hexdigest()
        self._base_ctrl = {
            "mode": mode,
            "delay_s": 0.0,
            "ort_filename": self.ort_lib.name,
            "tone_f32_sha256": tone_f32_sha,
            "silence_f32_sha256": silence_f32_sha,
            "golden_payload": {
                "precision": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["precision"],
                "text": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["text"],
                "fragments": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["fragments"],
            },
        }
        self.set_control()

        members = []
        for role, fname, data in (
            ("graph", "te.int8.onnx", b"fake-te-onnx"),
            ("external_weights", "indic-conformer-600m.int8.weights", b"fake-weights"),
            ("tokens", "tokens.txt", b"0 <blk>\n1 \xe0\xb0\x88\n"),
        ):
            p = self.model_dir / fname
            p.write_bytes(data)
            members.append(
                {
                    "role": role,
                    "filename": fname,
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        # Co-resident hi.int8.onnx on disk — MUST NEVER be enabled or served!
        (self.model_dir / "hi.int8.onnx").write_bytes(b"fake-hi-onnx-never-enabled")

        self.config_path = self.root / "speech-v2-profiles.json"
        cfg = {
            "worker_executable": str(self.worker_bin),
            "worker_sha256": hashlib.sha256(self.worker_bin.read_bytes()).hexdigest(),
            "worker_size_bytes": self.worker_bin.stat().st_size,
            "ort_library": str(self.ort_lib),
            "ort_sha256": hashlib.sha256(self.ort_lib.read_bytes()).hexdigest(),
            "ort_size_bytes": self.ort_lib.stat().st_size,
            "pool_size": 1,
            "num_threads": 2,
            "max_queue": max_queue,
            "startup_timeout_s": startup_timeout_s,
            "request_timeout_s": request_timeout_s,
            "shutdown_timeout_s": 2.0,
            "profiles": {
                "indic-600m-ext2-r1-te": {
                    "enabled": True,
                    "adapter": "sherpa-nemo-ctc-v1",
                    "precision": "token_onset",
                    "generation_dir": str(self.model_dir),
                    "sample_rate": 16000,
                    "max_window_samples": 240000,
                    "expected_vocab_size": 5633,
                    "expected_subsampling_factor": 8,
                    "members": members,
                }
            },
        }
        self.config_path.write_text(json.dumps(cfg), encoding="utf-8")

    def set_control(self, **updates) -> None:
        doc = dict(self._base_ctrl)
        doc.update(updates)
        self.control_path.write_text(json.dumps(doc), encoding="utf-8")

    def recorded_worker_pids(self) -> list[int]:
        if not self.pid_log_path.is_file():
            return []
        return [int(line) for line in self.pid_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def cleanup(self) -> None:
        self._tmp.cleanup()


class FakeAuthorizer:
    def __init__(self, gw_mod=ratls_gateway, policy: allowance_mod.Policy | None = None) -> None:
        self._gw_mod = gw_mod
        self.policy = policy or allowance_mod.Policy(
            daily=10_000_000,
            cooldown_ms=1,
            audio_per_second=100,
            max_inflight=4,
        )

    def authorize(self, credential: str) -> allowance_mod.Authorization:
        if credential != "valid-cred":
            raise self._gw_mod.EntitlementRejectedError("bad credential")
        return allowance_mod.Authorization(journal="journal-test-1", policy=self.policy)


class CountingAudioUpstream:
    """Loopback TCP listener counting every accepted upstream connection."""

    def __init__(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.accepted_connections = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with self._lock:
                self.accepted_connections += 1
            with conn:
                conn.settimeout(5.0)
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                if b"\r\n\r\n" in data:
                    head, rest = bytes(data).split(b"\r\n\r\n", 1)
                    length = 0
                    for line in head.split(b"\r\n")[1:]:
                        k, _, v = line.partition(b":")
                        if k.strip().lower() == b"content-length":
                            length = int(v.strip())
                    body = bytearray(rest)
                    while len(body) < length:
                        chunk = conn.recv(min(65536, length - len(body)))
                        if not chunk:
                            break
                        body.extend(chunk)
                payload = b'{"text":"counting upstream ok"}'
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"X-Sol-Audio-Milliseconds: 1000\r\n"
                    + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + payload
                )

    def close(self) -> None:
        self._stop.set()
        self.listener.close()
        self.thread.join(timeout=5.0)


class LoopbackEntitlementAuthority:
    """Minimal loopback entitlement endpoint for subprocess gateway tests."""

    def __init__(self, accepted_token: str = "valid-cred") -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                authorized = (
                    self.path == "/spp/authorize"
                    and self.headers.get("X-Sol-Entitlement") == accepted_token
                )
                self.send_response(204 if authorized else 401)
                self.send_header("Cache-Control", "no-store")
                if authorized:
                    self.send_header("X-Sol-SPP-Journal", "J" * 43)
                self.end_headers()

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)


def allowance_used(gw, journal: str = "journal-test-1") -> int:
    key = hmac.new(gw.allowance._key, journal.encode("ascii"), hashlib.sha256).digest()
    deadline = time.monotonic() + 2.0
    while True:
        with gw.allowance._lock:
            state = gw.allowance._states.get(key)
            if state is None:
                return 0
            if state.active == 0 or time.monotonic() >= deadline:
                return state.used
        time.sleep(0.005)


def open_ratls_client(port: int) -> tuple[SSL.Connection, socket.socket]:
    nonce = b"1" * ratls_gateway.OWNER_NONCE_BYTES
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    raw.sendall(ratls_gateway.PREFACE_MAGIC + nonce)
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
    conn = SSL.Connection(ctx, raw)
    conn.setblocking(1)
    conn.set_connect_state()
    conn.set_tlsext_host_name(b"spp-engine")
    conn.do_handshake()
    conn.sendall(
        f"GET {ratls_gateway.EXPORTER_PROOF_PATH} HTTP/1.1\r\nHost: spp-engine\r\nContent-Length: 0\r\n\r\n".encode("ascii")
    )
    head, _body = recv_tls_http(conn)
    assert b"200 OK" in head, head
    return conn, raw


def recv_tls_http(conn: SSL.Connection) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("EOF reading headers")
        buf.extend(chunk)
    head, rest = bytes(buf).split(b"\r\n\r\n", 1)
    length = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v.strip())
    body = bytearray(rest)
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            raise ConnectionError("EOF reading body")
        body.extend(chunk)
    return head, bytes(body[:length])


def send_tls_post(
    conn: SSL.Connection,
    path: str,
    body: bytes,
    *,
    content_type: str | None = None,
    connection: str = "keep-alive",
) -> tuple[int, dict[str, str], bytes]:
    ct = content_type or f"multipart/form-data; boundary={BOUNDARY}"
    req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: spp-engine\r\n"
        f"Authorization: Bearer valid-cred\r\n"
        f"Content-Type: {ct}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {connection}\r\n\r\n"
    ).encode("ascii") + body
    conn.sendall(req)
    head, resp_body = recv_tls_http(conn)
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, headers, resp_body


def start_inprocess_gateway(
    gw_mod,
    audio_port: int,
    *,
    enable_audio_v2: bool | None = None,
    audio_v2_max_window_ms: int | None = None,
    authorizer: FakeAuthorizer | None = None,
):
    collector = gw_mod.CommandCollector(
        [sys.executable, str(ROOT / "test" / "fake-ratls-collector.py")],
        timeout=15,
    )
    kwargs: dict[str, object] = {
        "socket_timeout": 15,
        "audio_upstream": ("127.0.0.1", audio_port),
    }
    if enable_audio_v2 is not None:
        kwargs["enable_audio_v2"] = enable_audio_v2
    if audio_v2_max_window_ms is not None:
        kwargs["audio_v2_max_window_ms"] = audio_v2_max_window_ms
    server = gw_mod.GatewayServer(
        ("127.0.0.1", 0),
        collector,
        authorizer or FakeAuthorizer(gw_mod=gw_mod),
        ("127.0.0.1", 9),
        **kwargs,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def http_request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


class Python310AndHygieneTest(unittest.TestCase):
    def test_runtime_and_derived_modules_parse_under_python_310_ast(self) -> None:
        banned_311_attrs = {"UTC", "StrEnum", "Self", "tomllib"}
        derived_gw_bytes, _record = speech_v2_gateway_patch.render_gateway_v2(
            (ROOT / "ratls_gateway.py").read_bytes()
        )
        sources: list[tuple[str, str]] = [
            (name, (ROOT / name).read_text(encoding="utf-8"))
            for name in ("speech_v2_wire.py", "asr_shim.py", "asr_shim_v2.py", "ratls_gateway.py")
        ]
        sources.append(("ratls_gateway_v2.py", derived_gw_bytes.decode("utf-8")))
        for name, src in sources:
            tree = ast.parse(src, filename=name, feature_version=(3, 10))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], banned_311_attrs, name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], banned_311_attrs, name)
                    for alias in node.names:
                        self.assertNotIn(alias.name, banned_311_attrs, name)
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, banned_311_attrs, name)

    def test_speech_v2_wire_and_asr_shim_v2_strict_import_allowlists(self) -> None:
        wire_allowed = set(sys.stdlib_module_names) | {"strict_wav"}
        shim_v2_allowed = set(sys.stdlib_module_names) | {"asr_shim", "speech_v2_wire", "strict_wav"}
        for filename, allowed in (
            ("speech_v2_wire.py", wire_allowed),
            ("asr_shim_v2.py", shim_v2_allowed),
        ):
            tree = ast.parse((ROOT / filename).read_text(encoding="utf-8"), filename=filename)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], allowed, f"{filename}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertIn(node.module.split(".")[0], allowed, f"{filename}: {node.module}")

    def test_static_ast_v2_constants_match_across_derived_gateway_shim_v2_and_wire(self) -> None:
        derived_gw_bytes, _record = speech_v2_gateway_patch.render_gateway_v2(
            (ROOT / "ratls_gateway.py").read_bytes()
        )
        gw_base_consts = extract_top_level_int_constants(
            (ROOT / "ratls_gateway.py").read_text(encoding="utf-8"), "ratls_gateway.py"
        )
        shim_base_consts = extract_top_level_int_constants(
            (ROOT / "asr_shim.py").read_text(encoding="utf-8"), "asr_shim.py"
        )
        gw_v2_consts = extract_top_level_int_constants(
            derived_gw_bytes.decode("utf-8"), "ratls_gateway_v2.py"
        )
        shim_v2_consts = extract_top_level_int_constants(
            (ROOT / "asr_shim_v2.py").read_text(encoding="utf-8"), "asr_shim_v2.py"
        )
        wire_consts = extract_top_level_int_constants(
            (ROOT / "speech_v2_wire.py").read_text(encoding="utf-8"), "speech_v2_wire.py"
        )

        # Baseline files stay free of v2 constants.
        self.assertNotIn("MAX_AUDIO_V2_BODY_BYTES", gw_base_consts)
        self.assertNotIn("MAX_AUDIO_V2_WINDOW_MS", gw_base_consts)
        self.assertNotIn("MAX_AUDIO_V2_FALLBACK_MS", gw_base_consts)
        self.assertNotIn("MAX_V2_REQUEST_BYTES", shim_base_consts)

        # Opt-in derived gateway, subclass shim, wire module, and fixture stay in lockstep.
        self.assertEqual(gw_v2_consts["MAX_AUDIO_V2_BODY_BYTES"], shim_v2_consts["MAX_V2_REQUEST_BYTES"])
        self.assertEqual(shim_v2_consts["MAX_V2_REQUEST_BYTES"], wire_consts["MAX_V2_REQUEST_BYTES"])
        self.assertEqual(gw_v2_consts["MAX_AUDIO_V2_WINDOW_MS"], wire_consts["MAX_V2_WINDOW_MS"])
        self.assertEqual(wire_consts["MAX_V2_WINDOW_MS"], 30000)
        self.assertEqual(gw_v2_consts["MAX_AUDIO_V2_FALLBACK_MS"], 15000)
        self.assertEqual(GOLDEN_FIXTURE["route"]["max_window_ms"], wire_consts["MAX_V2_WINDOW_MS"])
        self.assertEqual(GOLDEN_FIXTURE["pinned_profile"]["max_window_samples"], 240000)


class DefaultProdParityAndFour404SurfacesTest(unittest.TestCase):
    def test_literal_baseline_default_staging_parity(self) -> None:
        self.assertEqual(spp_appliance.RUNTIME_SOURCE,
                         BASELINE_RUNTIME_SOURCE[:5] + ("boot_evidence.py",) + BASELINE_RUNTIME_SOURCE[5:])
        with tempfile.TemporaryDirectory() as tmp:
            base, staged = Path(tmp) / "base", Path(tmp) / "staged"
            spp_appliance.copy_tracked_source(ROOT, base, BASELINE_RUNTIME_SOURCE)
            spp_appliance.copy_tracked_source(ROOT, staged)
            def inventory(directory):
                return {p.relative_to(directory): (p.stat().st_mode, p.read_bytes())
                        for p in directory.rglob("*") if p.is_file()}
            expected = inventory(base)
            expected[Path("boot_evidence.py")] = (0o100644, (ROOT / "boot_evidence.py").read_bytes())
            self.assertEqual(inventory(staged), expected)
        self.assertEqual(spp_appliance.SPEECH_V2_RUNTIME_SOURCE, ("speech_v2_wire.py", "asr_shim_v2.py"))

        gw_prod = spp_appliance.unit_gateway("prod")
        asr_prod = spp_appliance.unit_asr("prod")
        self.assertEqual(hashlib.sha256(gw_prod.encode("utf-8")).hexdigest(), BASELINE_UNIT_GATEWAY_PROD_SHA256)
        self.assertEqual(hashlib.sha256(asr_prod.encode("utf-8")).hexdigest(), BASELINE_UNIT_ASR_PROD_SHA256)
        self.assertIn("ExecStart=/usr/bin/python3 /opt/conf-proc/ratls_gateway.py ", gw_prod)
        self.assertIn("ExecStart=/opt/asr-root/usr/bin/python3.10 /opt/conf-proc/asr_shim.py ", asr_prod)

        # Baseline ratls_gateway.py matches pinned preimage digest.
        self.assertEqual(
            hashlib.sha256((ROOT / "ratls_gateway.py").read_bytes()).hexdigest(),
            speech_v2_gateway_patch.GATEWAY_INPUT_SHA256,
        )

        # Default smoke_imports matches exact baseline command vectors.
        recorded_calls: list[list[str]] = []

        def fake_run(argv: list[str], **_kwargs):
            recorded_calls.append(list(argv))
            return mock.Mock(returncode=0, stderr="")

        with mock.patch.object(spp_appliance.subprocess, "run", side_effect=fake_run):
            spp_appliance.smoke_imports(Path("/tmp/fake-tree"))
        expected_smoke = [list(BASELINE_SMOKE_BASE) + list(tail) for tail in BASELINE_SMOKE_TAILS]
        self.assertEqual(recorded_calls, expected_smoke)

        # Default build-id formula matches baseline identically for None and empty dict.
        rev = "4dbae896151c0616b04e0d4f31c1cef389f8504c"
        expected_build_id = hashlib.sha256(f"{rev}\0prod".encode("ascii")).hexdigest()
        self.assertEqual(spp_appliance.compute_build_id(rev, "prod"), expected_build_id)
        self.assertEqual(spp_appliance.compute_build_id(rev, "prod", {}), expected_build_id)

        # Default parsers reject opt-in speech v2 flags.
        with self.assertRaises(SystemExit) as gw_ctx:
            ratls_gateway.build_parser().parse_args(["--enable-audio-v2"])
        self.assertNotEqual(gw_ctx.exception.code, 0)
        with self.assertRaises(SystemExit) as gw_ms_ctx:
            ratls_gateway.build_parser().parse_args(["--audio-v2-max-window-ms", "15000"])
        self.assertNotEqual(gw_ms_ctx.exception.code, 0)
        with self.assertRaises(SystemExit) as asr_ctx:
            asr_shim.build_parser().parse_args(
                ["--model-path", "x.nemo", "--model-sha256", "a" * 64, "--v2-profiles-config", "/etc/spp/v2.json"]
            )
        self.assertNotEqual(asr_ctx.exception.code, 0)

    def test_all_four_disabled_surfaces_return_404_and_default_v1_works(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-404-") as tmpdir:
            tree, *_ = stage_opt_in_tree(Path(tmpdir))
            staged_gw_v2 = load_module_from_path(
                "staged_ratls_gateway_v2_404", tree / "opt/conf-proc/ratls_gateway_v2.py"
            )
            staged_shim_v2 = load_module_from_path(
                "staged_asr_shim_v2_404", tree / "opt/conf-proc/asr_shim_v2.py"
            )

            wav = build_canonical_wav(golden_tone_pcm())
            v2_body = build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], wav)
            v1_body = build_v1_multipart(wav)

            # (a) Default ratls_gateway.py: /v2 -> 404 with 0 upstream accepts; positive twin /v1 -> 200 (1 accept)
            counter_default = CountingAudioUpstream()
            gw_default, gw_default_t = start_inprocess_gateway(ratls_gateway, counter_default.port)
            try:
                conn, raw = open_ratls_client(gw_default.server_address[1])
                try:
                    st_v2, _, resp_v2 = send_tls_post(conn, "/v2/audio/transcriptions", v2_body)
                    self.assertEqual(st_v2, 404)
                    self.assertEqual(json.loads(resp_v2), {"error": "not found"})
                    self.assertEqual(counter_default.accepted_connections, 0)

                    st_v1, hdrs_v1, _ = send_tls_post(conn, "/v1/audio/transcriptions", v1_body)
                    self.assertEqual(st_v1, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                    self.assertEqual(counter_default.accepted_connections, 1)
                finally:
                    conn.close()
                    raw.close()
            finally:
                gw_default.shutdown()
                gw_default.server_close()
                gw_default_t.join(timeout=5.0)
                counter_default.close()

            # (b) Staged ratls_gateway_v2.py with enable_audio_v2=False: same 0 -> 1 proof
            counter_disabled = CountingAudioUpstream()
            gw_dis, gw_dis_t = start_inprocess_gateway(
                staged_gw_v2, counter_disabled.port, enable_audio_v2=False
            )
            try:
                conn, raw = open_ratls_client(gw_dis.server_address[1])
                try:
                    st_v2, _, resp_v2 = send_tls_post(conn, "/v2/audio/transcriptions", v2_body)
                    self.assertEqual(st_v2, 404)
                    self.assertEqual(json.loads(resp_v2), {"error": "not found"})
                    self.assertEqual(counter_disabled.accepted_connections, 0)

                    st_v1, hdrs_v1, _ = send_tls_post(conn, "/v1/audio/transcriptions", v1_body)
                    self.assertEqual(st_v1, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                    self.assertEqual(counter_disabled.accepted_connections, 1)
                finally:
                    conn.close()
                    raw.close()
            finally:
                gw_dis.shutdown()
                gw_dis.server_close()
                gw_dis_t.join(timeout=5.0)
                counter_disabled.close()

            # (c) Default asr_shim.py: /v2 -> 404; direct /v1/audio/models Parakeet-only;
            #     default ratls_gateway.py + default asr_shim.py -> /v1 200.
            default_shim = asr_shim.create_server(("127.0.0.1", 0), StubV1Transcriber)
            default_shim_t = threading.Thread(target=default_shim.serve_forever, daemon=True)
            default_shim_t.start()
            gw_pair = None
            gw_pair_t = None
            try:
                self.assertTrue(default_shim.worker.ready.wait(10.0))
                shim_port = default_shim.server_address[1]
                st, _, body = http_request(
                    shim_port,
                    "POST",
                    "/v2/audio/transcriptions",
                    body=v2_body,
                    headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                )
                self.assertEqual(st, 404)
                self.assertEqual(json.loads(body), {"error": "not found"})

                mst, _, mbody = http_request(shim_port, "GET", "/v1/audio/models")
                self.assertEqual(mst, 200)
                self.assertEqual([item["id"] for item in json.loads(mbody)["data"]], [asr_shim.MODEL_ID])

                gw_pair, gw_pair_t = start_inprocess_gateway(ratls_gateway, shim_port)
                conn, raw = open_ratls_client(gw_pair.server_address[1])
                try:
                    st_v1, hdrs_v1, body_v1 = send_tls_post(conn, "/v1/audio/transcriptions", v1_body)
                    self.assertEqual(st_v1, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                    self.assertEqual(json.loads(body_v1)["text"], "parakeet stub.")
                finally:
                    conn.close()
                    raw.close()
            finally:
                if gw_pair is not None:
                    gw_pair.shutdown()
                    gw_pair.server_close()
                if gw_pair_t is not None:
                    gw_pair_t.join(timeout=5.0)
                default_shim.shutdown()
                default_shim.server_close()
                default_shim_t.join(timeout=5.0)

            # (d) Staged asr_shim_v2.py with v2_pool=None: /v2 -> 404; /v1 -> 200; /v1/audio/models Parakeet-only
            disabled_shim = staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, v2_pool=None)
            disabled_shim_t = threading.Thread(target=disabled_shim.serve_forever, daemon=True)
            disabled_shim_t.start()
            try:
                self.assertTrue(disabled_shim.worker.ready.wait(10.0))
                dport = disabled_shim.server_address[1]
                st, _, body = http_request(
                    dport,
                    "POST",
                    "/v2/audio/transcriptions",
                    body=v2_body,
                    headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                )
                self.assertEqual(st, 404)
                self.assertEqual(json.loads(body), {"error": "not found"})

                st_v1, _, body_v1 = http_request(
                    dport,
                    "POST",
                    "/v1/audio/transcriptions",
                    body=v1_body,
                    headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                )
                self.assertEqual(st_v1, 200)
                self.assertEqual(json.loads(body_v1)["text"], "parakeet stub.")

                mst, _, mbody = http_request(dport, "GET", "/v1/audio/models")
                self.assertEqual(mst, 200)
                self.assertEqual([item["id"] for item in json.loads(mbody)["data"]], [asr_shim.MODEL_ID])
            finally:
                disabled_shim.shutdown()
                disabled_shim.server_close()
                disabled_shim_t.join(timeout=5.0)


class WorkerContentLifetimeTest(unittest.TestCase):
    def test_worker_releases_request_before_next_queue_wait(self) -> None:
        class TrackedBytes(bytearray):
            pass

        class Payload(dict):
            pass

        env = FakeV2Environment()
        self.addCleanup(env.cleanup)
        config = speech_v2_wire.load_v2_profiles_config(env.config_path)
        profile = next(iter(config.profiles.values()))
        for outcome in ("success", "response_error", "timeout", "cancel", "expired"):
            with self.subTest(outcome=outcome):
                refs = {}
                def track(name, value):
                    refs[name] = weakref.ref(value)
                    return value

                class Worker:
                    def decode(self, *_args, **_kwargs):
                        if outcome == "timeout":
                            raise speech_v2_wire.SpchTimeoutError()
                        return track("parsed_payload", Payload())

                    def kill_and_reap(self):
                        pass

                    def close(self):
                        pass

                def build_response(*_args):
                    if outcome == "response_error":
                        raise ValueError("simulated response error")
                    return track("response", TrackedBytes(b"synthetic response"))

                idle = threading.Event()
                class ObservedQueue(queue.Queue):
                    def get(self, *args, **kwargs):
                        if done.is_set():
                            idle.set()
                        return super().get(*args, **kwargs)

                pool = speech_v2_wire.SpeechV2Pool(config)
                worker = Worker()
                pool._workers[profile.profile_id][0] = worker
                jobs = ObservedQueue()
                pool._queues[profile.profile_id] = jobs
                meta = track("metadata", speech_v2_wire.V2RequestMeta(**make_meta(bytes(8))))
                job = track("job", speech_v2_wire._V2Job(
                    meta, profile, track("audio", TrackedBytes(8)),
                    time.monotonic() + (-1 if outcome == "expired" else 10),
                    track("callback", lambda: outcome == "cancel"),
                ))
                done = job.event
                jobs.put(job)
                thread = threading.Thread(target=pool._worker_loop, args=(profile.profile_id, 0))
                with mock.patch.object(speech_v2_wire, "build_v2_response_bytes", new=build_response), \
                        mock.patch.object(pool, "_respawn_slot", new=lambda *_: worker):
                    thread.start()
                    try:
                        self.assertTrue(idle.wait(4))
                        status = job.error.status if job.error else 200
                        self.assertEqual(status, {"success":200, "response_error":500, "timeout":504,
                                                  "cancel":499, "expired":504}[outcome])
                        del job, meta
                        gc.collect()
                        self.assertEqual([name for name, ref in refs.items() if ref() is not None], [])
                    finally:
                        jobs.put(None)
                        thread.join(4)
                    self.assertFalse(thread.is_alive())


class SpeechV2EndToEndTest(unittest.TestCase):
    """End-to-end worker/wire/metrics tests executing the actual staged asr_shim_v2.py."""

    _stage_tmp: tempfile.TemporaryDirectory
    _staged_tree: Path
    _staged_shim_v2 = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._stage_tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-e2e-stage-")
        tree, *_ = stage_opt_in_tree(Path(cls._stage_tmp.name))
        cls._staged_tree = tree
        cls._staged_shim_v2 = load_module_from_path(
            "staged_asr_shim_v2_e2e", tree / "opt/conf-proc/asr_shim_v2.py"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stage_tmp.cleanup()

    def setUp(self) -> None:
        self.env = FakeV2Environment(max_queue=2, request_timeout_s=1.5, startup_timeout_s=1.5)
        cfg = speech_v2_wire.load_v2_profiles_config(self.env.config_path)
        self.pool = speech_v2_wire.SpeechV2Pool(cfg)
        self.pool.start_and_verify()
        self.shim = self._staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, v2_pool=self.pool)
        self.shim_port = self.shim.server_address[1]
        self.shim_thread = threading.Thread(target=self.shim.serve_forever, daemon=True)
        self.shim_thread.start()
        self.assertTrue(self.shim.worker.ready.wait(10.0))

    def tearDown(self) -> None:
        pids = list(self.pool.qualification_stats()["worker_pids"])
        self.shim.shutdown()
        self.shim.server_close()
        self.shim_thread.join(timeout=5.0)
        for pid in pids:
            self.assertFalse(Path(f"/proc/{pid}").exists(), f"leaked worker pid {pid}")
        self.env.cleanup()

    def _shim_post(
        self, path: str, body: bytes, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}
        if headers:
            hdrs.update(headers)
        return http_request(self.shim_port, "POST", path, body=body, headers=hdrs)

    def _shim_get(self, path: str) -> tuple[int, bytes]:
        st, _, body = http_request(self.shim_port, "GET", path)
        return st, body

    def test_golden_telugu_and_silence_exchanges_and_spch_lockstep(self) -> None:
        tone_pcm = golden_tone_pcm()
        tone_wav = build_canonical_wav(tone_pcm)
        meta = GOLDEN_TELUGU_EXCHANGE["request_meta"]
        status, headers, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta, tone_wav))
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-sol-audio-milliseconds"], "1000")
        self.assertEqual(json.loads(body.decode("utf-8")), GOLDEN_TELUGU_EXCHANGE["response"]["json"])

        sil_pcm = golden_silence_pcm()
        sil_wav = build_canonical_wav(sil_pcm)
        s_meta = GOLDEN_SILENCE_EXCHANGE["request_meta"]
        status, headers, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(s_meta, sil_wav))
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-sol-audio-milliseconds"], "1000")
        self.assertEqual(json.loads(body.decode("utf-8")), GOLDEN_SILENCE_EXCHANGE["response"]["json"])

        m_status, m_body = self._shim_get("/v1/audio/models")
        self.assertEqual(m_status, 200)
        model_ids = [item["id"] for item in json.loads(m_body)["data"]]
        self.assertEqual(model_ids, [asr_shim.MODEL_ID])

        self.env.set_control(mode="bad_resp_header_sha")
        status, _, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta, tone_wav))
        self.assertEqual(status, 500)
        self.assertEqual(json.loads(body)["reason"], "inference_failed")
        self.env.set_control(mode="normal")
        deadline = time.monotonic() + 5.0
        while not self.pool.is_profile_ready("indic-600m-ext2-r1-te") and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.pool.is_profile_ready("indic-600m-ext2-r1-te"))

    def test_coresident_hindi_and_all_intake_negatives_rejected(self) -> None:
        tone_pcm = golden_tone_pcm()
        tone_wav = build_canonical_wav(tone_pcm)
        completed_before = self.pool.qualification_stats()["completed"]

        hi_meta = make_meta(tone_pcm, profile_id="indic-600m-ext2-r1-hi")
        status, _, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(hi_meta, tone_wav))
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["reason"], "profile_not_supported")

        cases = [
            (make_meta(tone_pcm, protocol_version=1), tone_wav, "protocol_version_unsupported"),
            (make_meta(tone_pcm, expected_precision="word_interval"), tone_wav, "precision_mismatch"),
            (make_meta(tone_pcm, sample_rate=24000), tone_wav, "sample_rate_mismatch"),
            (make_meta(tone_pcm, samples_len=0), tone_wav, "invalid_meta"),
            (make_meta(tone_pcm, samples_len=True), tone_wav, "invalid_meta"),
            (make_meta(tone_pcm, samples_len=240001), tone_wav, "audio_window_too_long"),
            (make_meta(tone_pcm, samples_len=15999), tone_wav, "samples_len_mismatch"),
            (make_meta(tone_pcm, audio_sha256="0" * 64), tone_wav, "audio_digest_mismatch"),
            (make_meta(tone_pcm), b"not-a-wav-file" * 10, "invalid_audio"),
            (b'{"protocol_version":2,"protocol_version":2}', tone_wav, "invalid_meta"),
        ]
        for meta, wav, expected_reason in cases:
            st, _, resp = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta, wav))
            self.assertEqual(st, 400, f"expected 400 for {expected_reason}, got {st} {resp}")
            self.assertEqual(json.loads(resp)["reason"], expected_reason)

        st, _, resp = self._shim_post(
            "/v2/audio/transcriptions",
            build_v2_multipart(make_meta(tone_pcm), tone_wav, extra_fields={"extra": b"1"}),
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(resp)["reason"], "invalid_multipart")

        raw_sock = socket.create_connection(("127.0.0.1", self.shim_port), timeout=5)
        try:
            raw_sock.sendall(b"POST /v2/audio/transcriptions HTTP/1.1\r\nHost: localhost\r\n\r\n")
            resp_411 = raw_sock.recv(4096)
            self.assertIn(b"411", resp_411)
        finally:
            raw_sock.close()

        raw_sock = socket.create_connection(("127.0.0.1", self.shim_port), timeout=5)
        try:
            oversize = speech_v2_wire.MAX_V2_REQUEST_BYTES + 1
            raw_sock.sendall(
                f"POST /v2/audio/transcriptions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {oversize}\r\n\r\n".encode("ascii")
            )
            resp_413 = raw_sock.recv(4096)
            self.assertIn(b"413", resp_413)
        finally:
            raw_sock.close()

        self.assertEqual(self.pool.qualification_stats()["completed"], completed_before)

    def test_metrics_non_derivability_v2_queue_depth_and_content_free_logs(self) -> None:
        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        logger = self._staged_shim_v2.LOG
        prev_level = logger.level
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        try:
            wav = build_canonical_wav(golden_tone_pcm())
            v2_body = build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], wav)

            # Non-vacuous queue depth check: hold slot 0 busy and queue a second v2 request
            self.env.set_control(mode="normal", delay_s=0.45)
            v2_statuses: list[int] = []

            def _run_v2() -> None:
                st, _, _ = self._shim_post("/v2/audio/transcriptions", v2_body)
                v2_statuses.append(st)

            t1 = threading.Thread(target=_run_v2)
            t2 = threading.Thread(target=_run_v2)
            t1.start()
            time.sleep(0.05)
            t2.start()

            max_queue_depth = 0
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and max_queue_depth < 1:
                mst, mbody = self._shim_get("/metrics")
                self.assertEqual(mst, 200)
                for line in mbody.decode("utf-8").splitlines():
                    if line.startswith("spp_asr_queue_depth "):
                        max_queue_depth = max(max_queue_depth, int(line.split()[-1]))
                if max_queue_depth >= 1:
                    break
                time.sleep(0.02)

            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
            self.env.set_control(mode="normal", delay_s=0.0)
            self.assertEqual(v2_statuses, [200, 200])
            self.assertGreaterEqual(max_queue_depth, 1, "spp_asr_queue_depth must reflect queued v2 requests")

            # Plus 2 v1 requests + a v2 400 error that logs "rejected request"
            for _ in range(2):
                st, _, _ = self._shim_post("/v1/audio/transcriptions", build_v1_multipart(wav))
                self.assertEqual(st, 200)
            st, _, _ = self._shim_post(
                "/v2/audio/transcriptions",
                build_v2_multipart(make_meta(golden_tone_pcm(), profile_id="indic-600m-ext2-r1-hi"), wav),
            )
            self.assertEqual(st, 400)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(prev_level)

        m_status, m_body = self._shim_get("/metrics")
        self.assertEqual(m_status, 200)
        metrics_text = m_body.decode("utf-8")
        self.assertNotIn("v2", metrics_text.lower())
        self.assertNotIn("indic", metrics_text.lower())
        self.assertNotIn("ఈ", metrics_text)

        allowed_metric_names = {
            "spp_asr_requests_total",
            "spp_asr_audio_seconds_total",
            "spp_asr_device_audio_seconds_total",
            "spp_asr_batches_total",
            "spp_asr_batched_requests_total",
            "spp_asr_inference_seconds_total",
            "spp_asr_queue_depth",
            "spp_asr_ready",
        }
        allowed_outcomes = {"ok", "rejected", "too_large", "not_ready", "backpressure", "timeout", "error"}
        ok_count = None
        batched_count = None
        for line in metrics_text.splitlines():
            if not line or line.startswith("#"):
                continue
            metric_name = line.split("{", 1)[0].split(" ", 1)[0]
            self.assertIn(metric_name, allowed_metric_names)
            if line.startswith('spp_asr_requests_total{outcome="'):
                outcome = line.split('"')[1]
                self.assertIn(outcome, allowed_outcomes)
                if outcome == "ok":
                    ok_count = int(line.split()[-1])
            elif line.startswith("spp_asr_batched_requests_total "):
                batched_count = int(line.split()[-1])
        self.assertEqual(ok_count, 4)
        self.assertEqual(batched_count, ok_count)

        logs_text = log_buf.getvalue()
        self.assertIn("rejected request", logs_text, "log capture must observe actual v2 rejection log")
        self.assertNotIn("ఈ", logs_text)
        self.assertNotIn("indic-600m-ext2-r1-te", logs_text)
        self.assertNotIn("indic-600m-ext2-r1-hi", logs_text)

    def test_queue_full_429_and_queued_client_disconnect_skipped(self) -> None:
        self.env.set_control(mode="normal", delay_s=0.45)
        wav = build_canonical_wav(golden_silence_pcm())
        body = build_v2_multipart(GOLDEN_SILENCE_EXCHANGE["request_meta"], wav)

        results: list[int] = []
        threads: list[threading.Thread] = []

        def _call() -> None:
            st, _, _ = self._shim_post("/v2/audio/transcriptions", body)
            results.append(st)

        for _ in range(4):
            t = threading.Thread(target=_call)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=10.0)
        self.assertIn(429, results)
        self.assertGreaterEqual(self.pool.qualification_stats()["queue_full"], 1)

        t_busy = threading.Thread(target=_call)
        t_busy.start()
        time.sleep(0.1)
        raw = socket.create_connection(("127.0.0.1", self.shim_port), timeout=5)
        req = (
            f"POST /v2/audio/transcriptions HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        raw.sendall(req)
        time.sleep(0.05)
        raw.close()
        t_busy.join(timeout=10.0)
        self.env.set_control(mode="normal", delay_s=0.0)
        time.sleep(0.2)
        self.assertGreaterEqual(self.pool.qualification_stats()["cancelled_queued"], 1)

    def test_960kib_stdin_deadlock_and_decode_timeout_reap_without_affecting_v1(self) -> None:
        pcm_15s = bytes(240_000 * 2)
        wav_15s = build_canonical_wav(pcm_15s)
        meta_15s = make_meta(pcm_15s)
        old_pids = list(self.pool.qualification_stats()["worker_pids"])
        self.assertEqual(len(old_pids), 1)
        old_pid = old_pids[0]

        self.env.set_control(mode="hang_decode")
        t0 = time.monotonic()
        st, _, resp = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta_15s, wav_15s))
        elapsed = time.monotonic() - t0
        self.assertEqual(st, 504)
        self.assertEqual(json.loads(resp)["reason"], "request_timeout")
        self.assertLess(elapsed, 6.0)
        self.assertFalse(Path(f"/proc/{old_pid}").exists(), "timed-out worker must be reaped")

        v1_st, _, _ = self._shim_post(
            "/v1/audio/transcriptions", build_v1_multipart(build_canonical_wav(golden_silence_pcm()))
        )
        self.assertEqual(v1_st, 200)

        self.env.set_control(mode="normal")
        deadline = time.monotonic() + 8.0
        while not self.pool.is_profile_ready("indic-600m-ext2-r1-te") and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.pool.is_profile_ready("indic-600m-ext2-r1-te"))
        self.assertGreaterEqual(self.pool.qualification_stats()["restarted"], 1)

        env_pipe = FakeV2Environment(request_timeout_s=0.6)
        try:
            cfg_pipe = speech_v2_wire.load_v2_profiles_config(env_pipe.config_path)
            worker = speech_v2_wire.SpchV1Worker(cfg_pipe, cfg_pipe.profiles["indic-600m-ext2-r1-te"])
            worker.start()
            wpid = worker.pid
            env_pipe.set_control(mode="hang_stdin_after_open")
            worker.decode(golden_silence_pcm(), 16000, timeout_s=2.0)
            time.sleep(0.05)
            t0 = time.monotonic()
            with self.assertRaises(speech_v2_wire.SpchTimeoutError):
                worker.decode(pcm_15s, 240_000, timeout_s=0.6)
            self.assertLess(time.monotonic() - t0, 3.0)
            worker.kill_and_reap()
            assert wpid is not None
            self.assertFalse(Path(f"/proc/{wpid}").exists())
        finally:
            env_pipe.cleanup()

        env_hang = FakeV2Environment(startup_timeout_s=0.5, mode="hang_open")
        try:
            cfg_hang = speech_v2_wire.load_v2_profiles_config(env_hang.config_path)
            pool_hang = speech_v2_wire.SpeechV2Pool(cfg_hang)
            t0 = time.monotonic()
            with self.assertRaises(speech_v2_wire.SpchTimeoutError):
                pool_hang.start_and_verify()
            self.assertLess(time.monotonic() - t0, 3.0)
        finally:
            env_hang.cleanup()

    def test_startup_error_after_v2_pool_start_reaps_workers(self) -> None:
        env_err = FakeV2Environment(request_timeout_s=1.5, startup_timeout_s=1.5)
        try:
            fake_nemo = env_err.root / "fake.nemo"
            fake_nemo.write_bytes(b"fake-nemo-model")
            fake_nemo_sha = hashlib.sha256(fake_nemo.read_bytes()).hexdigest()
            with mock.patch.object(
                self._staged_shim_v2, "create_server", side_effect=OSError("simulated bind failure")
            ):
                with self.assertRaises(OSError):
                    self._staged_shim_v2.main(
                        [
                            "--host",
                            "127.0.0.1",
                            "--port",
                            "0",
                            "--model-path",
                            str(fake_nemo),
                            "--model-sha256",
                            fake_nemo_sha,
                            "--skip-cc-gate",
                            "--v2-profiles-config",
                            str(env_err.config_path),
                        ]
                    )
            pids = env_err.recorded_worker_pids()
            self.assertGreaterEqual(len(pids), 1, "expected worker to start before create_server failure")
            for pid in pids:
                self.assertFalse(Path(f"/proc/{pid}").exists(), f"leaked worker pid {pid} after startup error")
        finally:
            env_err.cleanup()


class RealRelayAndAllowanceTest(unittest.TestCase):
    """Real RA-TLS relay & allowance tests executing BOTH staged v2 modules."""

    _stage_tmp: tempfile.TemporaryDirectory
    _staged_gw_v2 = None
    _staged_shim_v2 = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._stage_tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-relay-stage-")
        tree, *_ = stage_opt_in_tree(Path(cls._stage_tmp.name))
        cls._staged_gw_v2 = load_module_from_path(
            "staged_ratls_gateway_v2_relay", tree / "opt/conf-proc/ratls_gateway_v2.py"
        )
        cls._staged_shim_v2 = load_module_from_path(
            "staged_asr_shim_v2_relay", tree / "opt/conf-proc/asr_shim_v2.py"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stage_tmp.cleanup()

    def setUp(self) -> None:
        self.env = FakeV2Environment(max_queue=2, request_timeout_s=0.8)
        cfg = speech_v2_wire.load_v2_profiles_config(self.env.config_path)
        self.pool = speech_v2_wire.SpeechV2Pool(cfg)
        self.pool.start_and_verify()
        self.shim = self._staged_shim_v2.create_server(
            ("127.0.0.1", 0),
            StubV1Transcriber,
            request_timeout_s=0.8,
            v2_pool=self.pool,
        )
        self.shim_port = self.shim.server_address[1]
        self.shim_thread = threading.Thread(target=self.shim.serve_forever, daemon=True)
        self.shim_thread.start()
        self.assertTrue(self.shim.worker.ready.wait(10.0))

    def tearDown(self) -> None:
        self.shim.shutdown()
        self.shim.server_close()
        self.shim_thread.join(timeout=5.0)
        self.env.cleanup()

    def test_real_relay_v2_allowance_fractional_timeout_429_503_overlap_and_v1_coexistence(self) -> None:
        auth = FakeAuthorizer(gw_mod=self._staged_gw_v2)
        gw, gw_thread = start_inprocess_gateway(
            self._staged_gw_v2, self.shim_port, enable_audio_v2=True, authorizer=auth
        )
        try:
            conn, raw = open_ratls_client(gw.server_address[1])
            try:
                # 1. Fractional milliseconds: 16,001 samples = 1000.0625 ms -> ceil 1001 ms, header stripped
                pcm_frac = bytes(16001 * 2)
                wav_frac = build_canonical_wav(pcm_frac)
                body_frac = build_v2_multipart(make_meta(pcm_frac), wav_frac)
                st, hdrs, _resp = send_tls_post(conn, "/v2/audio/transcriptions", body_frac)
                self.assertEqual(st, 200)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                expected_units = allowance_mod.audio_units(1001, auth.policy)
                self.assertEqual(allowance_used(gw), expected_units)

                # A metadata parser limit is a client rejection. No ledger debit.
                with mock.patch.object(self._staged_shim_v2.speech_v2_wire, "loads_strict_json",
                                       side_effect=RecursionError("simulated parser limit")):
                    st, _, data = send_tls_post(conn, "/v2/audio/transcriptions", body_frac)
                self.assertEqual(st, 400)
                self.assertEqual(json.loads(data)["reason"], "invalid_meta")
                self.assertEqual(allowance_used(gw), expected_units)

                # 2. Oversize > 2 MiB rejected 413 at gateway without charging allowance or touching shim
                oversize_hdr = (
                    f"POST /v2/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                    f"Authorization: Bearer valid-cred\r\n"
                    f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n"
                    f"Content-Length: {self._staged_gw_v2.MAX_AUDIO_V2_BODY_BYTES + 1}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                conn2, raw2 = open_ratls_client(gw.server_address[1])
                try:
                    conn2.sendall(oversize_hdr)
                    head_413, _ = recv_tls_http(conn2)
                    self.assertIn(b"413", head_413)
                finally:
                    conn2.close()
                    raw2.close()
                self.assertEqual(allowance_used(gw), expected_units)

                # 3. Overlapping 25.0s recording: 15,000 ms + 11,500 ms = 26,500 ms accounted
                pcm_w1 = bytes(240_000 * 2)
                pcm_w2 = bytes(184_000 * 2)
                for pcm_win, ms in ((pcm_w1, 15000), (pcm_w2, 11500)):
                    st, hdrs, _ = send_tls_post(
                        conn,
                        "/v2/audio/transcriptions",
                        build_v2_multipart(make_meta(pcm_win), build_canonical_wav(pcm_win)),
                    )
                    self.assertEqual(st, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                    expected_units += allowance_mod.audio_units(ms, auth.policy)
                self.assertEqual(allowance_used(gw), expected_units)

                # 4. Upstream shim 429 (queue full) through real gateway relay -> 0 allowance units!
                sil_body = build_v2_multipart(
                    GOLDEN_SILENCE_EXCHANGE["request_meta"], build_canonical_wav(golden_silence_pcm())
                )
                self.env.set_control(mode="normal", delay_s=0.45)
                bg_threads: list[threading.Thread] = []

                def _fill_shim() -> None:
                    http_request(
                        self.shim_port,
                        "POST",
                        "/v2/audio/transcriptions",
                        body=sil_body,
                        headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                    )

                for _ in range(3):  # 1 inflight + 2 queued fills max_queue=2
                    bt = threading.Thread(target=_fill_shim)
                    bt.start()
                    bg_threads.append(bt)
                deadline_q = time.monotonic() + 2.0
                while self.pool.queue_depth() < 2 and time.monotonic() < deadline_q:
                    time.sleep(0.02)
                st_429, _, _ = send_tls_post(conn, "/v2/audio/transcriptions", sil_body)
                self.assertEqual(st_429, 429)
                self.assertEqual(allowance_used(gw), expected_units)
                self.env.set_control(mode="normal", delay_s=0.0)
                for bt in bg_threads:
                    bt.join(timeout=10.0)

                # 5. V2 timeout (504) on 1.0 s clip -> shim emits actual validated PCM ms (1,000 ms)
                self.env.set_control(mode="hang_decode")
                st, hdrs_504, _resp = send_tls_post(conn, "/v2/audio/transcriptions", sil_body)
                self.assertEqual(st, 504)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_504)
                expected_units += allowance_mod.audio_units(1000, auth.policy)
                self.assertEqual(allowance_used(gw), expected_units)

                # 6. Upstream shim 503 while respawning through real gateway relay -> 0 allowance units!
                self.env.set_control(mode="hang_open")
                st_503, _, _ = send_tls_post(conn, "/v2/audio/transcriptions", sil_body)
                self.assertEqual(st_503, 503)
                self.assertEqual(allowance_used(gw), expected_units)

                # 7. Concurrent v1 Parakeet request succeeds on same attested keep-alive channel
                st_v1, hdrs_v1, _ = send_tls_post(
                    conn,
                    "/v1/audio/transcriptions",
                    build_v1_multipart(build_canonical_wav(golden_silence_pcm())),
                )
                self.assertEqual(st_v1, 200)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                expected_units += allowance_mod.audio_units(1000, auth.policy)
                self.assertEqual(allowance_used(gw), expected_units)
            finally:
                conn.close()
                raw.close()
        finally:
            self.env.set_control(mode="normal")
            gw.shutdown()
            gw.server_close()
            gw_thread.join(timeout=5.0)

    def test_gateway_caps_malformed_v2_duration_429_503_zero_charge_and_preserves_v1_330s_fallback(self) -> None:
        scripted: list[bytes] = [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: 99999\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: abc\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: 1000\r\nX-Sol-Audio-Milliseconds: 2000\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 504 Gateway Timeout\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            b"",  # upstream EOF before headers -> v2 bounded at 15,000 ms
        ]
        listener = socket.create_server(("127.0.0.1", 0))
        up_port = listener.getsockname()[1]

        def _serve_scripted() -> None:
            for payload in scripted:
                conn, _ = listener.accept()
                try:
                    conn.settimeout(5)
                    conn.recv(4096)
                    if payload:
                        conn.sendall(payload)
                finally:
                    conn.close()

        t = threading.Thread(target=_serve_scripted, daemon=True)
        t.start()
        auth = FakeAuthorizer(gw_mod=self._staged_gw_v2)
        gw, gw_thread = start_inprocess_gateway(
            self._staged_gw_v2, up_port, enable_audio_v2=True, authorizer=auth
        )
        try:
            conn, raw = open_ratls_client(gw.server_address[1])
            expected = 0
            try:
                # 4 v2 calls (99999, abc, duplicate, 500) -> each capped at 15,000 ms
                for _ in range(4):
                    _st, hdrs, _ = send_tls_post(conn, "/v2/audio/transcriptions", b"x")
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                    expected += allowance_mod.audio_units(15_000, auth.policy)
                self.assertEqual(allowance_used(gw), expected)

                # 5th & 6th calls: v2 upstream 429 and 503 -> 0 allowance units!
                st_429, _, _ = send_tls_post(conn, "/v2/audio/transcriptions", b"x")
                self.assertEqual(st_429, 429)
                st_503, _, _ = send_tls_post(conn, "/v2/audio/transcriptions", b"x")
                self.assertEqual(st_503, 503)
                self.assertEqual(allowance_used(gw), expected)

                # 7th call is v1 504 -> MUST still fall back to 330,000 ms!
                st_v1, _, _ = send_tls_post(conn, "/v1/audio/transcriptions", b"x")
                self.assertEqual(st_v1, 504)
                expected += allowance_mod.audio_units(330_000, auth.policy)
                self.assertEqual(allowance_used(gw), expected)

                # 8th call is v2 upstream EOF -> bounded at 15,000 ms
                try:
                    send_tls_post(conn, "/v2/audio/transcriptions", b"x")
                except (ConnectionError, SSL.Error):
                    pass
                expected += allowance_mod.audio_units(15_000, auth.policy)
            finally:
                conn.close()
                raw.close()
            time.sleep(0.1)
            self.assertEqual(allowance_used(gw), expected)
        finally:
            gw.shutdown()
            gw.server_close()
            gw_thread.join(timeout=5.0)
            listener.close()
            t.join(timeout=5.0)


class StagedSubprocessExecutionTest(unittest.TestCase):
    """Execute BOTH staged entrypoints as isolated OS subprocesses without ROOT on PYTHONPATH."""

    def test_isolated_subprocesses_and_unit_execstart_flag_parity(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-subproc-") as tmpdir:
            root = Path(tmpdir)
            tree, *_ = stage_opt_in_tree(root)
            staged_gw_path = tree / "opt/conf-proc/ratls_gateway_v2.py"
            staged_shim_path = tree / "opt/conf-proc/asr_shim_v2.py"

            # Verify staged parsers accept the exact ExecStart flags produced by opt-in systemd units.
            gw_unit = spp_appliance.unit_gateway("prod", enable_audio_v2=True)
            asr_unit = spp_appliance.unit_asr("prod", speech_v2_config="/etc/spp/speech-v2-profiles.json")
            gw_exec = next(line.split("=", 1)[1] for line in gw_unit.splitlines() if line.startswith("ExecStart="))
            asr_exec = next(line.split("=", 1)[1] for line in asr_unit.splitlines() if line.startswith("ExecStart="))
            gw_argv = shlex.split(gw_exec)
            asr_argv = shlex.split(asr_exec)
            self.assertEqual(gw_argv[1], "/opt/conf-proc/ratls_gateway_v2.py")
            self.assertEqual(asr_argv[1], "/opt/conf-proc/asr_shim_v2.py")

            staged_gw_mod = load_module_from_path("staged_gw_cli_check", staged_gw_path)
            staged_shim_mod = load_module_from_path("staged_shim_cli_check", staged_shim_path)
            parsed_gw = staged_gw_mod.build_parser().parse_args(gw_argv[2:])
            self.assertTrue(parsed_gw.enable_audio_v2)
            self.assertTrue(parsed_gw.status_proofs)
            parsed_asr = staged_shim_mod.build_parser().parse_args(asr_argv[2:])
            self.assertEqual(parsed_asr.v2_profiles_config, "/etc/spp/speech-v2-profiles.json")

            # Prepare completely isolated runtime outside ROOT.
            outside_dir = root / "outside"
            outside_dir.mkdir()
            collector_copy = outside_dir / "fake-collector.py"
            shutil.copy2(ROOT / "test" / "fake-ratls-collector.py", collector_copy)
            stub_site = outside_dir / "asr-site-packages"
            write_stub_asr_site_packages(stub_site)
            fake_nemo = outside_dir / "parakeet.nemo"
            fake_nemo.write_bytes(b"fake-parakeet-model-payload")
            fake_nemo_sha = hashlib.sha256(fake_nemo.read_bytes()).hexdigest()

            v2_env = FakeV2Environment(max_queue=2, request_timeout_s=5.0, startup_timeout_s=5.0)
            authority = LoopbackEntitlementAuthority()
            shim_proc: subprocess.Popen | None = None
            gw_proc: subprocess.Popen | None = None
            try:
                # 1. Launch staged asr_shim_v2.py with ONLY stub_site on PYTHONPATH (matching UNIT_ASR!).
                shim_env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "PYTHONPATH": str(stub_site),
                    "PYTHONNOUSERSITE": "1",
                }
                shim_proc = subprocess.Popen(
                    [
                        sys.executable,
                        str(staged_shim_path),
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "0",
                        "--model-path",
                        str(fake_nemo),
                        "--model-sha256",
                        fake_nemo_sha,
                        "--skip-cc-gate",
                        "--v2-profiles-config",
                        str(v2_env.config_path),
                    ],
                    cwd=str(outside_dir),
                    env=shim_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert shim_proc.stdout is not None
                shim_ready_line = shim_proc.stdout.readline()
                if not shim_ready_line:
                    err = shim_proc.stderr.read() if shim_proc.stderr else ""
                    self.fail(f"staged asr_shim_v2 exited early: {err}")
                shim_port = int(json.loads(shim_ready_line)["port"])

                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    try:
                        hst, _, _ = http_request(shim_port, "GET", "/health")
                        if hst == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.05)
                else:
                    self.fail("staged asr_shim_v2 subprocess never became ready")

                # 2. Launch staged ratls_gateway_v2.py with PYTHONPATH pointing ONLY at tree/opt/conf-proc.
                gw_env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "PYTHONPATH": str(tree / "opt/conf-proc"),
                    "PYTHONNOUSERSITE": "1",
                }
                gw_proc = subprocess.Popen(
                    [
                        sys.executable,
                        str(staged_gw_path),
                        "--listen-host",
                        "127.0.0.1",
                        "--listen-port",
                        "0",
                        "--metrics-port",
                        "0",
                        "--upstream-port",
                        "9",
                        "--audio-upstream-port",
                        str(shim_port),
                        "--collector-command",
                        f"{sys.executable} {collector_copy}",
                        "--entitlement-url",
                        f"http://127.0.0.1:{authority.port}/spp/authorize",
                        "--enable-audio-v2",
                    ],
                    cwd=str(outside_dir),
                    env=gw_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert gw_proc.stdout is not None
                gw_ready_line = gw_proc.stdout.readline()
                if not gw_ready_line:
                    err = gw_proc.stderr.read() if gw_proc.stderr else ""
                    self.fail(f"staged ratls_gateway_v2 exited early: {err}")
                gw_port = int(json.loads(gw_ready_line)["port"])

                # 3. Over ONE real RA-TLS channel, verify golden Telugu v2 AND v1 Parakeet 200!
                tone_wav = build_canonical_wav(golden_tone_pcm())
                conn, raw = open_ratls_client(gw_port)
                try:
                    st_v2, hdrs_v2, body_v2 = send_tls_post(
                        conn,
                        "/v2/audio/transcriptions",
                        build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], tone_wav),
                    )
                    self.assertEqual(st_v2, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs_v2)
                    self.assertEqual(json.loads(body_v2.decode("utf-8")), GOLDEN_TELUGU_EXCHANGE["response"]["json"])

                    st_v1, hdrs_v1, body_v1 = send_tls_post(
                        conn, "/v1/audio/transcriptions", build_v1_multipart(tone_wav)
                    )
                    self.assertEqual(st_v1, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                    self.assertEqual(json.loads(body_v1.decode("utf-8"))["text"], "parakeet stub.")
                finally:
                    conn.close()
                    raw.close()

                # 4. Shut down gateway, then send real SIGTERM to asr_shim_v2 and verify exit 0 + 0 leaked workers.
                gw_proc.terminate()
                gw_proc.communicate(timeout=5)
                gw_proc = None

                worker_pids = v2_env.recorded_worker_pids()
                self.assertGreaterEqual(len(worker_pids), 1)
                shim_proc.send_signal(signal.SIGTERM)
                _out, shim_err = shim_proc.communicate(timeout=10)
                self.assertEqual(shim_proc.returncode, 0, f"asr_shim_v2 SIGTERM rc={shim_proc.returncode}: {shim_err}")
                shim_proc = None

                for pid in worker_pids:
                    self.assertFalse(Path(f"/proc/{pid}").exists(), f"leaked worker pid {pid} after SIGTERM")
            finally:
                for proc in (gw_proc, shim_proc):
                    if proc is not None and proc.poll() is None:
                        proc.kill()
                        proc.communicate(timeout=5)
                authority.close()
                v2_env.cleanup()


class OptInApplianceRecipeTest(unittest.TestCase):
    def _assert_no_v2_files_staged(self, tree: Path, *, allow_preexisting_gw_v2: bool = False) -> None:
        if not allow_preexisting_gw_v2:
            self.assertFalse((tree / "opt/conf-proc/ratls_gateway_v2.py").exists())
            self.assertFalse((tree / "opt/conf-proc/ratls_gateway_v2.py").is_symlink())
        self.assertFalse((tree / "opt/conf-proc/asr_shim_v2.py").exists())
        self.assertFalse((tree / "opt/conf-proc/speech_v2_wire.py").exists())
        self.assertFalse((tree / "opt/spp/speech-worker").exists())
        self.assertFalse((tree / "opt/spp/models/speech-v2").exists())
        self.assertFalse((tree / "etc/spp/speech-v2-profiles.json").exists())

    def test_opt_in_staging_provenance_sbom_units_smoke_and_build_id(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-app-") as tmpdir:
            root = Path(tmpdir)
            tree, _repo, _ws, _mpath, _mobj, cfg_rel, all_origins, meta = stage_opt_in_tree(root)

            # 1. File modes & relational digest parity
            staged_base_gw = tree / "opt/conf-proc/ratls_gateway.py"
            staged_v2_gw = tree / "opt/conf-proc/ratls_gateway_v2.py"
            self.assertEqual(cfg_rel, "/etc/spp/speech-v2-profiles.json")
            self.assertEqual(meta["speech_v2_profiles"], ["indic-600m-ext2-r1-te"])
            self.assertEqual(staged_v2_gw.stat().st_mode & 0o777, 0o644)
            self.assertEqual((tree / "opt/spp/speech-worker/solstone-speech-worker").stat().st_mode & 0o777, 0o555)
            self.assertEqual(
                (tree / "opt/spp/models/speech-v2/indic-600m-ext2-r1-te/te.int8.onnx").stat().st_mode & 0o777,
                0o444,
            )
            self.assertEqual((tree / "etc/spp/speech-v2-profiles.json").stat().st_mode & 0o777, 0o444)

            gw_meta = meta["speech_v2_gateway_patch"]
            assert isinstance(gw_meta, dict)
            base_gw_sha = hashlib.sha256(staged_base_gw.read_bytes()).hexdigest()
            v2_gw_sha = hashlib.sha256(staged_v2_gw.read_bytes()).hexdigest()
            self.assertEqual(base_gw_sha, speech_v2_gateway_patch.GATEWAY_INPUT_SHA256)
            self.assertEqual(gw_meta["source"], "ratls_gateway.py")
            self.assertEqual(gw_meta["path"], "opt/conf-proc/ratls_gateway_v2.py")
            self.assertEqual(gw_meta["input_sha256"], base_gw_sha)
            self.assertEqual(gw_meta["output_sha256"], v2_gw_sha)
            self.assertNotEqual(v2_gw_sha, base_gw_sha)

            # 2. Explicit origin ownership & SPDX SBOM package checksum parity
            by_name = {str(o["name"]): o for o in all_origins}
            self.assertIn("opt/conf-proc/ratls_gateway.py", by_name["conf-proc"]["files"])
            self.assertIn("opt/conf-proc/asr_shim.py", by_name["conf-proc"]["files"])
            self.assertNotIn("opt/conf-proc/ratls_gateway_v2.py", by_name["conf-proc"]["files"])
            self.assertNotIn("opt/conf-proc/asr_shim_v2.py", by_name["conf-proc"]["files"])
            self.assertEqual(
                by_name["conf-proc-speech-v2"]["files"],
                ["opt/conf-proc/asr_shim_v2.py", "opt/conf-proc/speech_v2_wire.py"],
            )
            patch_origin = by_name["speech-v2-gateway-patch"]
            self.assertEqual(patch_origin["kind"], "recipe")
            self.assertEqual(patch_origin["version"], "1")
            self.assertEqual(patch_origin["sha256"], v2_gw_sha)
            self.assertEqual(patch_origin["input_sha256"], base_gw_sha)
            self.assertEqual(patch_origin["files"], ["opt/conf-proc/ratls_gateway_v2.py"])

            dummy_boot = root / "boot-stub"
            dummy_boot.write_bytes(b"boot")
            sbom = generate_image_sbom(
                tree,
                all_origins,
                {
                    "stub": dummy_boot,
                    "kernel_bzimage": dummy_boot,
                    "initrd": dummy_boot,
                    "kernel_release": "6.8.0-test",
                    "ukify": dummy_boot,
                },
            )
            spdx_ids = [pkg["SPDXID"] for pkg in sbom["packages"]]
            self.assertEqual(len(spdx_ids), len(set(spdx_ids)), "duplicate SPDXID in SBOM")
            patch_pkgs = [
                pkg for pkg in sbom["packages"] if pkg["SPDXID"] == "SPDXRef-Package-recipe-speech-v2-gateway-patch"
            ]
            self.assertEqual(len(patch_pkgs), 1)
            self.assertIn({"algorithm": "SHA256", "checksumValue": v2_gw_sha}, patch_pkgs[0]["checksums"])
            check_image_sbom(tree, sbom)

            # 3. Opt-in unit switching, staged file existence, hardening, and missing-anchor guards
            opt_gw_unit = spp_appliance.unit_gateway("prod", enable_audio_v2=True)
            opt_asr_unit = spp_appliance.unit_asr("prod", speech_v2_config=cfg_rel)
            self.assertIn("/opt/conf-proc/ratls_gateway_v2.py ", opt_gw_unit)
            self.assertNotIn("/opt/conf-proc/ratls_gateway.py", opt_gw_unit)
            self.assertIn("--status-proofs --enable-audio-v2\n", opt_gw_unit)
            self.assertIn("/opt/conf-proc/asr_shim_v2.py ", opt_asr_unit)
            self.assertNotIn("/opt/conf-proc/asr_shim.py", opt_asr_unit)
            self.assertIn("--v2-profiles-config /etc/spp/speech-v2-profiles.json\n", opt_asr_unit)

            for unit_text in (opt_gw_unit, opt_asr_unit):
                exec_line = next(line.split("=", 1)[1] for line in unit_text.splitlines() if line.startswith("ExecStart="))
                for tok in shlex.split(exec_line):
                    if tok.startswith("/opt/conf-proc/"):
                        self.assertTrue((tree / tok.lstrip("/")).is_file(), f"missing staged script {tok}")

            (tree / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
            (tree / "etc/group").write_text("root:x:0:\n")
            (tree / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
            (tree / "etc/systemd/system/spp-gateway.service").write_text(opt_gw_unit)
            (tree / "etc/systemd/system/spp-asr.service").write_text(opt_asr_unit)
            (tree / "etc/systemd/system/sglang.service").write_text(spp_appliance.unit_sglang("prod"))
            spp_appliance.harden_service_identities(tree)
            asr_hardened = (tree / "etc/systemd/system/spp-asr.service").read_text()
            gw_hardened = (tree / "etc/systemd/system/spp-gateway.service").read_text()
            self.assertIn("User=spp-asr", asr_hardened)
            self.assertIn("NoNewPrivileges=yes", asr_hardened)
            self.assertIn("CapabilityBoundingSet=", asr_hardened)
            self.assertIn("/opt/conf-proc/asr_shim_v2.py ", asr_hardened)
            self.assertIn("--v2-profiles-config /etc/spp/speech-v2-profiles.json", asr_hardened)
            self.assertIn("User=spp-gateway", gw_hardened)
            self.assertIn("/opt/conf-proc/ratls_gateway_v2.py ", gw_hardened)
            self.assertIn("--enable-audio-v2", gw_hardened)

            # Per-anchor missing-anchor negatives (removing one anchor alone fails closed)
            with mock.patch.object(
                spp_appliance,
                "UNIT_GATEWAY",
                spp_appliance.UNIT_GATEWAY.replace("/opt/conf-proc/ratls_gateway.py ", "/opt/conf-proc/other.py "),
            ):
                with self.assertRaisesRegex(ValueError, "unit_gateway script"):
                    spp_appliance.unit_gateway("prod", enable_audio_v2=True)
            with mock.patch.object(
                spp_appliance,
                "UNIT_GATEWAY",
                spp_appliance.UNIT_GATEWAY.replace("--status-proofs\n", "--other-flag\n"),
            ):
                with self.assertRaisesRegex(ValueError, "unit_gateway flags"):
                    spp_appliance.unit_gateway("prod", enable_audio_v2=True)
            with mock.patch.object(
                spp_appliance,
                "UNIT_ASR",
                spp_appliance.UNIT_ASR.replace("/opt/conf-proc/asr_shim.py ", "/opt/conf-proc/other.py "),
            ):
                with self.assertRaisesRegex(ValueError, "unit_asr script"):
                    spp_appliance.unit_asr("prod", speech_v2_config=cfg_rel)
            with mock.patch.object(
                spp_appliance,
                "UNIT_ASR",
                spp_appliance.UNIT_ASR.replace(f"--model-sha256 {spp_appliance.PARAKEET_SHA}\n", "--other-flag\n"),
            ):
                with self.assertRaisesRegex(ValueError, "unit_asr flags"):
                    spp_appliance.unit_asr("prod", speech_v2_config=cfg_rel)

            # 4. smoke_imports per-interpreter placement for opt-in
            opt_smoke_calls: list[list[str]] = []

            def fake_run(argv: list[str], **_kwargs):
                opt_smoke_calls.append(list(argv))
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(spp_appliance.subprocess, "run", side_effect=fake_run):
                spp_appliance.smoke_imports(tree, speech_v2_config=cfg_rel)
            self.assertEqual(len(opt_smoke_calls), 4)
            asr_code = opt_smoke_calls[0][-1]
            gw_code = opt_smoke_calls[1][-1]
            self.assertIn("asr_shim_v2", asr_code)
            self.assertIn("speech_v2_wire.load_v2_profiles_config('/etc/spp/speech-v2-profiles.json')", asr_code)
            self.assertNotIn("ratls_gateway_v2", asr_code)
            self.assertIn("ratls_gateway_v2", gw_code)
            self.assertNotIn("asr_shim_v2", gw_code)

            # 5. assemble_rootfs_prod delegates to compute_build_id; opt-in digest folds manifest + output sha
            app_ast = ast.parse((ROOT / "appliance" / "spp_appliance.py").read_text(encoding="utf-8"))
            prod_fn = next(
                n for n in app_ast.body if isinstance(n, ast.FunctionDef) and n.name == "assemble_rootfs_prod"
            )
            called_names = {
                n.func.id for n in ast.walk(prod_fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            }
            self.assertIn("compute_build_id", called_names)

            rev = "a" * 40
            id_default = spp_appliance.compute_build_id(rev, "prod")
            id_opt_in = spp_appliance.compute_build_id(rev, "prod", meta)
            self.assertNotEqual(id_opt_in, id_default)

            meta_flip_manifest = json.loads(json.dumps(meta))
            meta_flip_manifest["speech_v2_manifest_sha256"] = ("0" if meta["speech_v2_manifest_sha256"][0] != "0" else "1") + meta["speech_v2_manifest_sha256"][1:]
            self.assertNotEqual(spp_appliance.compute_build_id(rev, "prod", meta_flip_manifest), id_opt_in)

            meta_flip_gw = json.loads(json.dumps(meta))
            old_out = meta_flip_gw["speech_v2_gateway_patch"]["output_sha256"]
            meta_flip_gw["speech_v2_gateway_patch"]["output_sha256"] = ("0" if old_out[0] != "0" else "1") + old_out[1:]
            self.assertNotEqual(spp_appliance.compute_build_id(rev, "prod", meta_flip_gw), id_opt_in)

            meta_missing_gw_sha = json.loads(json.dumps(meta))
            del meta_missing_gw_sha["speech_v2_gateway_patch"]["output_sha256"]
            with self.assertRaisesRegex(ValueError, "output_sha256"):
                spp_appliance.compute_build_id(rev, "prod", meta_missing_gw_sha)

            meta_missing_gw_obj = {"speech_v2_manifest_sha256": meta["speech_v2_manifest_sha256"]}
            with self.assertRaisesRegex(ValueError, "speech_v2_gateway_patch"):
                spp_appliance.compute_build_id(rev, "prod", meta_missing_gw_obj)

    def test_staging_verifies_worker_and_profile_notice_destinations(self) -> None:
        original_copy = shutil.copyfile
        for target in ("LICENSE", "NOTICE.txt"):
            with self.subTest(notice=target), tempfile.TemporaryDirectory() as scratch:
                def copy_with_changed_notice(src, dst, *args, **kwargs):
                    copied = original_copy(src, dst, *args, **kwargs)
                    if Path(dst).name == target and "/tree/opt/spp/" in str(dst):
                        content = Path(dst).read_bytes()
                        Path(dst).write_bytes(bytes([content[0] ^ 1]) + content[1:])
                    return copied
                with mock.patch.object(shutil, "copyfile", new=copy_with_changed_notice):
                    with self.assertRaisesRegex(SystemExit, "staged speech-v2 notice differs"):
                        stage_opt_in_tree(Path(scratch))

    def test_single_fault_negative_controls_fail_closed_with_zero_v2_files_staged(self) -> None:
        # Non-prod stage must reject --speech-v2-manifest loudly
        with self.assertRaisesRegex(SystemExit, "prod"):
            spp_appliance.main(["--stage", "1a", "--speech-v2-manifest", "x.json"])

        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-neg-") as tmpdir:
            root = Path(tmpdir)
            ws = root / "ws"
            manifest_path, manifest_obj = build_valid_speech_v2_manifest(root, ws)

            def _fresh_case(name: str, *, stage_base: bool = True) -> tuple[Path, Path]:
                case_dir = root / name
                repo_dir = seed_clean_git_repo(case_dir / "repo")
                tree = case_dir / "tree"
                tree.mkdir(parents=True, exist_ok=True)
                if stage_base:
                    spp_appliance.copy_tracked_source(repo_dir, tree / "opt/conf-proc")
                return repo_dir, tree

            # (a) Committed 1-byte repo edit + matching pre-staged copy -> preimage mismatch
            repo_a, tree_a = _fresh_case("case_preimage_drift", stage_base=False)
            (repo_a / "ratls_gateway.py").write_bytes((repo_a / "ratls_gateway.py").read_bytes() + b"\n")
            subprocess.run(["git", "-C", str(repo_a), "add", "ratls_gateway.py"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_a),
                    "-c",
                    "user.email=t@solstone.app",
                    "-c",
                    "user.name=T",
                    "commit",
                    "-qm",
                    "drift gateway",
                ],
                check=True,
            )
            spp_appliance.copy_tracked_source(repo_a, tree_a / "opt/conf-proc")
            with self.assertRaisesRegex(SystemExit, "input digest mismatch"):
                spp_appliance.verify_and_stage_speech_v2(tree_a, manifest_path, ws, repo=repo_a)
            self._assert_no_v2_files_staged(tree_a)

            # (b) Committed symlink repo/ratls_gateway.py pointing to exact baseline bytes
            repo_b, tree_b = _fresh_case("case_repo_symlink", stage_base=True)
            target_b = root / "real_baseline_gw.py"
            target_b.write_bytes((ROOT / "ratls_gateway.py").read_bytes())
            (repo_b / "ratls_gateway.py").unlink()
            (repo_b / "ratls_gateway.py").symlink_to(target_b)
            subprocess.run(["git", "-C", str(repo_b), "add", "ratls_gateway.py"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_b),
                    "-c",
                    "user.email=t@solstone.app",
                    "-c",
                    "user.name=T",
                    "commit",
                    "-qm",
                    "symlink gateway",
                ],
                check=True,
            )
            with self.assertRaisesRegex(SystemExit, "repo gateway source must not be a symlink"):
                spp_appliance.verify_and_stage_speech_v2(tree_b, manifest_path, ws, repo=repo_b)
            self._assert_no_v2_files_staged(tree_b)

            # (c) Tampered pre-staged tree/opt/conf-proc/ratls_gateway.py
            repo_c, tree_c = _fresh_case("case_staged_tamper", stage_base=True)
            (tree_c / "opt/conf-proc/ratls_gateway.py").write_bytes(
                (tree_c / "opt/conf-proc/ratls_gateway.py").read_bytes() + b"\n"
            )
            with self.assertRaisesRegex(SystemExit, "diverges from repository source"):
                spp_appliance.verify_and_stage_speech_v2(tree_c, manifest_path, ws, repo=repo_c)
            self._assert_no_v2_files_staged(tree_c)

            # (d) Symlinked pre-staged tree/opt/conf-proc/ratls_gateway.py to exact baseline bytes
            repo_d, tree_d = _fresh_case("case_staged_symlink", stage_base=True)
            (tree_d / "opt/conf-proc/ratls_gateway.py").unlink()
            (tree_d / "opt/conf-proc/ratls_gateway.py").symlink_to(target_b)
            with self.assertRaisesRegex(SystemExit, "pre-staged gateway must not be a symlink"):
                spp_appliance.verify_and_stage_speech_v2(tree_d, manifest_path, ws, repo=repo_d)
            self._assert_no_v2_files_staged(tree_d)

            # (e) Absent pre-staged tree/opt/conf-proc/ratls_gateway.py
            repo_e, tree_e = _fresh_case("case_staged_absent", stage_base=False)
            with self.assertRaisesRegex(SystemExit, "pre-staged baseline gateway missing"):
                spp_appliance.verify_and_stage_speech_v2(tree_e, manifest_path, ws, repo=repo_e)
            self._assert_no_v2_files_staged(tree_e)

            # (f1) Pre-existing tree/opt/conf-proc/ratls_gateway_v2.py
            repo_f1, tree_f1 = _fresh_case("case_preexisting_v2", stage_base=True)
            sentinel = b"# pre-existing sentinel\n"
            (tree_f1 / "opt/conf-proc/ratls_gateway_v2.py").write_bytes(sentinel)
            with self.assertRaisesRegex(SystemExit, "already exists"):
                spp_appliance.verify_and_stage_speech_v2(tree_f1, manifest_path, ws, repo=repo_f1)
            self.assertEqual((tree_f1 / "opt/conf-proc/ratls_gateway_v2.py").read_bytes(), sentinel)
            self._assert_no_v2_files_staged(tree_f1, allow_preexisting_gw_v2=True)

            # (f2) Symlinked tree/opt/conf-proc directory
            repo_f2, tree_f2 = _fresh_case("case_symlink_conf_proc_dir", stage_base=False)
            real_cp_dir = root / "real_conf_proc_dir"
            spp_appliance.copy_tracked_source(repo_f2, real_cp_dir)
            (tree_f2 / "opt").mkdir(parents=True, exist_ok=True)
            (tree_f2 / "opt/conf-proc").symlink_to(real_cp_dir)
            with self.assertRaisesRegex(SystemExit, "symlink component"):
                spp_appliance.verify_and_stage_speech_v2(tree_f2, manifest_path, ws, repo=repo_f2)
            self._assert_no_v2_files_staged(tree_f2)

            # (g) Valid pre-staged gateway + template / disabled hi / traversal / workspace symlink / digest mismatch
            repo_g1, tree_g1 = _fresh_case("case_template", stage_base=True)
            with self.assertRaisesRegex(SystemExit, "unpopulated template"):
                spp_appliance.verify_and_stage_speech_v2(
                    tree_g1, ROOT / "appliance" / "speech-v2-manifest.template.json", ws, repo=repo_g1
                )
            self._assert_no_v2_files_staged(tree_g1)

            repo_g2, tree_g2 = _fresh_case("case_disabled_hi", stage_base=True)
            bad_disabled = json.loads(json.dumps(manifest_obj))
            bad_disabled["profiles"]["indic-600m-ext2-r1-hi"] = dict(
                bad_disabled["profiles"]["indic-600m-ext2-r1-te"], enabled=False
            )
            bad_disabled_path = root / "bad_disabled.json"
            bad_disabled_path.write_text(json.dumps(bad_disabled), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "disabled profile prohibited"):
                spp_appliance.verify_and_stage_speech_v2(tree_g2, bad_disabled_path, ws, repo=repo_g2)
            self._assert_no_v2_files_staged(tree_g2)

            repo_g3, tree_g3 = _fresh_case("case_traversal", stage_base=True)
            bad_trav = json.loads(json.dumps(manifest_obj))
            bad_trav["profiles"]["../escape"] = bad_trav["profiles"].pop("indic-600m-ext2-r1-te")
            bad_trav_path = root / "bad_trav.json"
            bad_trav_path.write_text(json.dumps(bad_trav), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "invalid profile_id"):
                spp_appliance.verify_and_stage_speech_v2(tree_g3, bad_trav_path, ws, repo=repo_g3)
            self._assert_no_v2_files_staged(tree_g3)

            repo_g4, tree_g4 = _fresh_case("case_ws_symlink", stage_base=True)
            (ws / "linkdir").symlink_to(ws / "m")
            bad_sym = json.loads(json.dumps(manifest_obj))
            bad_sym["profiles"]["indic-600m-ext2-r1-te"]["notice"]["path"] = "linkdir/NOTICE.txt"
            bad_sym_path = root / "bad_sym.json"
            bad_sym_path.write_text(json.dumps(bad_sym), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "symlink"):
                spp_appliance.verify_and_stage_speech_v2(tree_g4, bad_sym_path, ws, repo=repo_g4)
            self._assert_no_v2_files_staged(tree_g4)

            repo_g5, tree_g5 = _fresh_case("case_worker_digest", stage_base=True)
            bad_sha = json.loads(json.dumps(manifest_obj))
            bad_sha["worker"]["binary"]["sha256"] = "f" * 64
            bad_sha_path = root / "bad_sha.json"
            bad_sha_path.write_text(json.dumps(bad_sha), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "sha256 mismatch"):
                spp_appliance.verify_and_stage_speech_v2(tree_g5, bad_sha_path, ws, repo=repo_g5)
            self._assert_no_v2_files_staged(tree_g5)


def _make_profile_files(base_dir: Path, specs: list[tuple[str, str, bytes]]) -> list[dict]:
    base_dir.mkdir(parents=True, exist_ok=True)
    members = []
    for role, fname, data in specs:
        p = base_dir / fname
        p.write_bytes(data)
        members.append(
            {
                "role": role,
                "filename": fname,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return members


def build_multi_profile_manifest(
    root: Path,
    ws: Path,
    *,
    include_thai: bool = True,
    include_mandarin: bool = True,
    mandarin_max_window_samples: int = 480000,
    thai_inline: bool = False,
    mandarin_inline: bool = False,
) -> tuple[Path, dict]:
    """Create a valid multi-profile manifest (Indic 15s + Thai 30s + Mandarin 30s)."""
    ws.mkdir(parents=True, exist_ok=True)
    inputs = {
        "w/solstone-speech-worker": b"\x7fELFworker",
        "w/libonnxruntime.so.1.31.0": b"\x7fELFort",
        "w/LICENSE": b"AGPL",
        "w/ORT-LICENSE": b"MIT",
        "te/te.int8.onnx": b"te-graph",
        "te/indic-conformer-600m.int8.weights": b"te-weights",
        "te/tokens.txt": b"0 <blk>\n",
        "te/NOTICE.txt": b"Indic notice",
        "th/encoder.int8.onnx": b"th-encoder",
        "th/encoder.int8.weights": b"th-weights",
        "th/decoder.onnx": b"th-decoder",
        "th/joiner.onnx": b"th-joiner",
        "th/tokens.txt": b"0 <blk>\n",
        "th/NOTICE.txt": b"Pathumma notice",
        "zh/encoder.int8.onnx": b"zh-encoder",
        "zh/encoder.int8.weights": b"zh-weights",
        "zh/decoder.onnx": b"zh-decoder",
        "zh/joiner.int8.onnx": b"zh-joiner",
        "zh/tokens.txt": b"0 <blk>\n",
        "zh/NOTICE.txt": b"X-ASR notice",
    }
    meta_map: dict[str, dict] = {}
    for rel, data in inputs.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        meta_map[rel] = {
            "filename": p.name,
            "path": rel,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    profiles: dict[str, dict] = {
        "indic-600m-ext2-r1-te": {
            "enabled": True,
            "adapter": "sherpa-nemo-ctc-v1",
            "precision": "token_onset",
            "sample_rate": 16000,
            "max_window_samples": 240000,
            "expected_vocab_size": 5633,
            "expected_subsampling_factor": 8,
            "members": [
                {"role": "graph", **meta_map["te/te.int8.onnx"]},
                {"role": "external_weights", **meta_map["te/indic-conformer-600m.int8.weights"]},
                {"role": "tokens", **meta_map["te/tokens.txt"]},
            ],
            "notice": meta_map["te/NOTICE.txt"],
        }
    }
    if include_thai:
        th_members = [
            {"role": "encoder_graph", **meta_map["th/encoder.int8.onnx"]},
            {"role": "decoder_graph", **meta_map["th/decoder.onnx"]},
            {"role": "joiner_graph", **meta_map["th/joiner.onnx"]},
            {"role": "tokens", **meta_map["th/tokens.txt"]},
        ]
        if not thai_inline:
            th_members.insert(1, {"role": "external_weights", **meta_map["th/encoder.int8.weights"]})
        profiles["pathumma-0.6b-ext2-r1-th"] = {
            "enabled": True,
            "adapter": "sherpa-nemo-transducer-v1",
            "precision": "token_onset",
            "sample_rate": 16000,
            "max_window_samples": 480000,
            "expected_vocab_size": 2048,
            "expected_subsampling_factor": 8,
            "members": th_members,
            "notice": meta_map["th/NOTICE.txt"],
        }
    if include_mandarin:
        zh_members = [
            {"role": "encoder_graph", **meta_map["zh/encoder.int8.onnx"]},
            {"role": "decoder_graph", **meta_map["zh/decoder.onnx"]},
            {"role": "joiner_graph", **meta_map["zh/joiner.int8.onnx"]},
            {"role": "tokens", **meta_map["zh/tokens.txt"]},
        ]
        if not mandarin_inline:
            zh_members.insert(1, {"role": "external_weights", **meta_map["zh/encoder.int8.weights"]})
        profiles["x-asr-zh-en-ext2-r1-zh-hans"] = {
            "enabled": True,
            "adapter": "sherpa-zipformer-transducer-v1",
            "precision": "token_onset",
            "sample_rate": 16000,
            "max_window_samples": mandarin_max_window_samples,
            "expected_vocab_size": 5000,
            "members": zh_members,
            "notice": meta_map["zh/NOTICE.txt"],
        }

    manifest_obj = {
        "schema": "sol-spp-speech-v2-manifest/v1",
        "runtime": {"pool_size": 1, "num_threads": 4, "max_queue": 4},
        "worker": {
            "version": "2.0.0",
            "binary": meta_map["w/solstone-speech-worker"],
            "ort_library": meta_map["w/libonnxruntime.so.1.31.0"],
            "notices": [meta_map["w/LICENSE"], meta_map["w/ORT-LICENSE"]],
        },
        "profiles": profiles,
    }
    manifest_path = root / "multi-manifest.json"
    manifest_path.write_text(json.dumps(manifest_obj), encoding="utf-8")
    return manifest_path, manifest_obj


class FakeMultiProfileV2Environment:
    """Isolated multi-profile SPCH v1 environment (Indic 15s + Thai 30s + Mandarin 30s)."""

    def __init__(
        self,
        *,
        max_queue: int = 2,
        request_timeout_s: float = 2.0,
        startup_timeout_s: float = 3.0,
        include_thai: bool = True,
        include_mandarin: bool = True,
        mandarin_max_window_samples: int = 480000,
        thai_inline: bool = False,
        mandarin_inline: bool = False,
    ) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-multi-")
        self.root = Path(self._tmp.name)
        self.worker_dir = self.root / "worker"
        self.worker_dir.mkdir(parents=True)

        self.worker_bin = self.worker_dir / "solstone-speech-worker"
        self.worker_bin.write_text(f"#!{sys.executable}\n{FAKE_WORKER_BODY}", encoding="utf-8")
        self.worker_bin.chmod(0o755)
        self.ort_lib = self.worker_dir / "libonnxruntime.so.1.31.0"
        self.ort_lib.write_bytes(b"\x7fELFfake-ort-1.31.0")
        self.ort_lib.chmod(0o644)

        self.control_path = self.worker_dir / "control.json"
        self.pid_log_path = self.worker_dir / "worker_pids.log"
        tone_f32_sha = hashlib.sha256(speech_v2_wire.pcm16le_to_f32le(golden_tone_pcm())).hexdigest()
        silence_f32_sha = hashlib.sha256(speech_v2_wire.pcm16le_to_f32le(golden_silence_pcm())).hexdigest()
        self._base_ctrl: dict[str, object] = {
            "mode": "normal",
            "delay_s": 0.0,
            "profiles": {},
            "ort_filename": self.ort_lib.name,
            "tone_f32_sha256": tone_f32_sha,
            "silence_f32_sha256": silence_f32_sha,
            "golden_payload": {
                "precision": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["precision"],
                "text": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["text"],
                "fragments": GOLDEN_TELUGU_EXCHANGE["response"]["json"]["fragments"],
            },
        }
        self.set_control()

        profiles: dict[str, dict] = {}
        te_dir = self.root / "models" / "indic-600m-ext2-r1-te"
        profiles["indic-600m-ext2-r1-te"] = {
            "enabled": True,
            "adapter": "sherpa-nemo-ctc-v1",
            "precision": "token_onset",
            "generation_dir": str(te_dir),
            "sample_rate": 16000,
            "max_window_samples": 240000,
            "expected_vocab_size": 5633,
            "expected_subsampling_factor": 8,
            "members": _make_profile_files(
                te_dir,
                [
                    ("graph", "te.int8.onnx", b"fake-te-graph"),
                    ("external_weights", "indic-conformer-600m.int8.weights", b"fake-te-weights"),
                    ("tokens", "tokens.txt", b"0 <blk>\n"),
                ],
            ),
        }
        if include_thai:
            th_dir = self.root / "models" / "pathumma-0.6b-ext2-r1-th"
            th_specs = [
                ("encoder_graph", "encoder.int8.onnx", b"fake-th-enc"),
                ("decoder_graph", "decoder.onnx", b"fake-th-dec"),
                ("joiner_graph", "joiner.onnx", b"fake-th-join"),
                ("tokens", "tokens.txt", b"0 <blk>\n"),
            ]
            if not thai_inline:
                th_specs.insert(1, ("external_weights", "encoder.int8.weights", b"fake-th-weights"))
            profiles["pathumma-0.6b-ext2-r1-th"] = {
                "enabled": True,
                "adapter": "sherpa-nemo-transducer-v1",
                "precision": "token_onset",
                "generation_dir": str(th_dir),
                "sample_rate": 16000,
                "max_window_samples": 480000,
                "expected_vocab_size": 2048,
                "expected_subsampling_factor": 8,
                "members": _make_profile_files(th_dir, th_specs),
            }
        if include_mandarin:
            zh_dir = self.root / "models" / "x-asr-zh-en-ext2-r1-zh-hans"
            zh_specs = [
                ("encoder_graph", "encoder.int8.onnx", b"fake-zh-enc"),
                ("decoder_graph", "decoder.onnx", b"fake-zh-dec"),
                ("joiner_graph", "joiner.int8.onnx", b"fake-zh-join"),
                ("tokens", "tokens.txt", b"0 <blk>\n"),
            ]
            if not mandarin_inline:
                zh_specs.insert(1, ("external_weights", "encoder.int8.weights", b"fake-zh-weights"))
            profiles["x-asr-zh-en-ext2-r1-zh-hans"] = {
                "enabled": True,
                "adapter": "sherpa-zipformer-transducer-v1",
                "precision": "token_onset",
                "generation_dir": str(zh_dir),
                "sample_rate": 16000,
                "max_window_samples": mandarin_max_window_samples,
                "expected_vocab_size": 5000,
                "members": _make_profile_files(zh_dir, zh_specs),
            }

        self.config_path = self.root / "speech-v2-profiles.json"
        self.cfg_dict = {
            "worker_executable": str(self.worker_bin),
            "worker_sha256": hashlib.sha256(self.worker_bin.read_bytes()).hexdigest(),
            "worker_size_bytes": self.worker_bin.stat().st_size,
            "ort_library": str(self.ort_lib),
            "ort_sha256": hashlib.sha256(self.ort_lib.read_bytes()).hexdigest(),
            "ort_size_bytes": self.ort_lib.stat().st_size,
            "pool_size": 1,
            "num_threads": 2,
            "max_queue": max_queue,
            "startup_timeout_s": startup_timeout_s,
            "request_timeout_s": request_timeout_s,
            "shutdown_timeout_s": 2.0,
            "profiles": profiles,
        }
        self.config_path.write_text(json.dumps(self.cfg_dict), encoding="utf-8")

    def set_control(self, **updates) -> None:
        doc = dict(self._base_ctrl)
        doc.update(updates)
        self.control_path.write_text(json.dumps(doc), encoding="utf-8")

    def recorded_worker_pids(self) -> list[int]:
        if not self.pid_log_path.is_file():
            return []
        return [int(line) for line in self.pid_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def cleanup(self) -> None:
        self._tmp.cleanup()


class TransducerSchemaAndMultiProfileTest(unittest.TestCase):
    """Per-adapter schema validation, strict SPCH contract, 30s deadlock safety, and multi-profile isolation."""

    _stage_tmp: tempfile.TemporaryDirectory
    _staged_shim_v2 = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._stage_tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-multi-stage-")
        tree, *_ = stage_opt_in_tree(Path(cls._stage_tmp.name))
        cls._staged_shim_v2 = load_module_from_path(
            "staged_asr_shim_v2_multi", tree / "opt/conf-proc/asr_shim_v2.py"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stage_tmp.cleanup()

    def test_per_adapter_config_and_manifest_validation_positive_and_negative_twins(self) -> None:
        # 1. Positive: 4-member inline AND 5-member external-data transducers + 3-member CTC
        for inline in (False, True):
            env = FakeMultiProfileV2Environment(thai_inline=inline, mandarin_inline=inline)
            try:
                cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
                self.assertEqual(
                    sorted(cfg.profiles.keys()),
                    ["indic-600m-ext2-r1-te", "pathumma-0.6b-ext2-r1-th", "x-asr-zh-en-ext2-r1-zh-hans"],
                )
                self.assertIsNone(cfg.profiles["x-asr-zh-en-ext2-r1-zh-hans"].expected_subsampling_factor)
                self.assertEqual(len(cfg.profiles["pathumma-0.6b-ext2-r1-th"].members), 4 if inline else 5)
                self.assertEqual(len(cfg.profiles["x-asr-zh-en-ext2-r1-zh-hans"].members), 4 if inline else 5)
            finally:
                env.cleanup()

        # 2. Negative twins on BOTH load_v2_profiles_config (ValueError) and verify_and_stage_speech_v2 (SystemExit)
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-schema-neg-") as tmpdir:
            root = Path(tmpdir)
            ws = root / "ws"
            base_manifest_path, base_manifest = build_multi_profile_manifest(root, ws)
            extra_file = ws / "extra.bin"
            extra_file.write_bytes(b"extra-member-bytes")
            extra_meta = {
                "filename": "extra.bin",
                "path": "extra.bin",
                "size_bytes": len(b"extra-member-bytes"),
                "sha256": hashlib.sha256(b"extra-member-bytes").hexdigest(),
            }
            upper_tok = ws / "zh/Tokens.txt"
            upper_tok.write_bytes(b"0 <blk>\n")
            upper_tok_meta = {
                "filename": "Tokens.txt",
                "path": "zh/Tokens.txt",
                "size_bytes": len(b"0 <blk>\n"),
                "sha256": hashlib.sha256(b"0 <blk>\n").hexdigest(),
            }

            def _mutate_manifest(mutator, name: str) -> None:
                doc = json.loads(json.dumps(base_manifest))
                mutator(doc)
                mpath = root / f"{name}.json"
                mpath.write_text(json.dumps(doc), encoding="utf-8")
                repo_dir = seed_clean_git_repo(root / f"repo_{name}")
                tree = root / f"tree_{name}"
                tree.mkdir(parents=True, exist_ok=True)
                spp_appliance.copy_tracked_source(repo_dir, tree / "opt/conf-proc")
                with self.assertRaises(SystemExit, msg=f"manifest case {name} must raise SystemExit"):
                    spp_appliance.verify_and_stage_speech_v2(tree, mpath, ws, repo=repo_dir)
                self.assertFalse((tree / "opt/conf-proc/ratls_gateway_v2.py").exists(), name)
                self.assertFalse((tree / "etc/spp/speech-v2-profiles.json").exists(), name)

            def _mutate_runtime(mutator, name: str) -> None:
                env = FakeMultiProfileV2Environment()
                try:
                    doc = json.loads(json.dumps(env.cfg_dict))
                    mutator(doc, env)
                    p = env.root / f"bad_{name}.json"
                    p.write_text(json.dumps(doc), encoding="utf-8")
                    with self.assertRaises(ValueError, msg=f"runtime case {name} must raise ValueError"):
                        speech_v2_wire.load_v2_profiles_config(p)
                finally:
                    env.cleanup()

            # CTC window > 240_000
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"].__setitem__("max_window_samples", 240001), "ctc_240001")
            _mutate_runtime(lambda d, _e: d["profiles"]["indic-600m-ext2-r1-te"].__setitem__("max_window_samples", 240001), "ctc_240001")
            # CTC missing external_weights
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"]["members"].pop(1), "ctc_missing_ext")
            _mutate_runtime(lambda d, _e: d["profiles"]["indic-600m-ext2-r1-te"]["members"].pop(1), "ctc_missing_ext")
            # CTC with encoder_graph
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"]["members"][0].__setitem__("role", "encoder_graph"), "ctc_enc_role")
            _mutate_runtime(lambda d, _e: d["profiles"]["indic-600m-ext2-r1-te"]["members"][0].__setitem__("role", "encoder_graph"), "ctc_enc_role")
            # CTC with 4th member
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"]["members"].append({"role": "decoder_graph", **extra_meta}), "ctc_extra4")
            _mutate_runtime(
                lambda d, e: (
                    (Path(d["profiles"]["indic-600m-ext2-r1-te"]["generation_dir"]) / "extra.bin").write_bytes(b"extra"),
                    d["profiles"]["indic-600m-ext2-r1-te"]["members"].append(
                        {"role": "decoder_graph", "filename": "extra.bin", "size_bytes": 5, "sha256": hashlib.sha256(b"extra").hexdigest()}
                    ),
                ),
                "ctc_extra4",
            )
            # Transducer window > 480_000
            _mutate_manifest(lambda d: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__("max_window_samples", 480001), "trans_480001")
            _mutate_runtime(lambda d, _e: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__("max_window_samples", 480001), "trans_480001")
            # Transducer with CTC graph role
            _mutate_manifest(lambda d: d["profiles"]["pathumma-0.6b-ext2-r1-th"]["members"][0].__setitem__("role", "graph"), "trans_graph_role")
            _mutate_runtime(lambda d, _e: d["profiles"]["pathumma-0.6b-ext2-r1-th"]["members"][0].__setitem__("role", "graph"), "trans_graph_role")
            # Transducer missing each required role
            for miss_role in ("encoder_graph", "decoder_graph", "joiner_graph", "tokens"):
                _mutate_manifest(
                    lambda d, r=miss_role: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__(
                        "members", [m for m in d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] if m["role"] != r]
                    ),
                    f"trans_miss_{miss_role}",
                )
                _mutate_runtime(
                    lambda d, _e, r=miss_role: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__(
                        "members", [m for m in d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] if m["role"] != r]
                    ),
                    f"trans_miss_{miss_role}",
                )
            # 5-member transducer containing all 4 required roles + 1 duplicate role (non-vacuous duplicate check)
            def _dup_enc_5(d):
                ms = [m for m in d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] if m["role"] != "external_weights"]
                ms.append({"role": "encoder_graph", **extra_meta})
                d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] = ms

            _mutate_manifest(_dup_enc_5, "trans_dup_enc_5")
            def _dup_enc_5_rt(d, _e):
                gdir = Path(d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["generation_dir"])
                (gdir / "extra.bin").write_bytes(b"extra")
                ms = [m for m in d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] if m["role"] != "external_weights"]
                ms.append({"role": "encoder_graph", "filename": "extra.bin", "size_bytes": 5, "sha256": hashlib.sha256(b"extra").hexdigest()})
                d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] = ms

            _mutate_runtime(_dup_enc_5_rt, "trans_dup_enc_5")
            # Unknown adapter
            _mutate_manifest(lambda d: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__("adapter", "sherpa-unknown-v9"), "unknown_adapter")
            _mutate_runtime(lambda d, _e: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__("adapter", "sherpa-unknown-v9"), "unknown_adapter")
            # Case-insensitive filename collision across members and notice
            _mutate_manifest(
                lambda d: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"][1].update(upper_tok_meta),
                "ci_member_collision",
            )
            _mutate_manifest(
                lambda d: d["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"].__setitem__("notice", upper_tok_meta),
                "ci_notice_collision",
            )
            # Out-of-range / bool runtime & profile bounds must raise SystemExit (never raw ValueError)
            _mutate_manifest(lambda d: d["runtime"].__setitem__("pool_size", True), "bool_pool_size")
            _mutate_manifest(lambda d: d["runtime"].__setitem__("num_threads", 0), "zero_threads")
            _mutate_manifest(lambda d: d["runtime"].__setitem__("request_timeout_s", 0.0), "zero_req_timeout")
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"].__setitem__("sample_rate", 8000), "bad_sr")
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"].__setitem__("max_window_samples", True), "bool_win")
            _mutate_manifest(lambda d: d["profiles"]["indic-600m-ext2-r1-te"].__setitem__("expected_vocab_size", 0), "zero_vocab")

            # Verify valid multi-profile manifest stages cleanly + produces valid SBOM
            repo_ok = seed_clean_git_repo(root / "repo_ok")
            tree_ok = root / "tree_ok"
            tree_ok.mkdir(parents=True, exist_ok=True)
            before_base = spp_appliance._inventory_files(tree_ok)
            spp_appliance.copy_tracked_source(repo_ok, tree_ok / "opt/conf-proc")
            head_rev = spp_appliance.require_clean_repo(repo_ok)
            base_origin = {
                "kind": "git",
                "name": "conf-proc",
                "version": head_rev[:12],
                "sha256": "",
                "revision": head_rev,
                "files": sorted(spp_appliance._inventory_files(tree_ok) - before_base),
            }
            cfg_rel, v2_origins, meta = spp_appliance.verify_and_stage_speech_v2(
                tree_ok, base_manifest_path, ws, repo=repo_ok
            )
            self.assertEqual(cfg_rel, "/etc/spp/speech-v2-profiles.json")
            self.assertEqual(meta["speech_v2_max_window_ms"], 30000)
            self.assertEqual(
                meta["speech_v2_profiles"],
                ["indic-600m-ext2-r1-te", "pathumma-0.6b-ext2-r1-th", "x-asr-zh-en-ext2-r1-zh-hans"],
            )
            dummy_boot = root / "boot-stub"
            dummy_boot.write_bytes(b"boot")
            sbom = generate_image_sbom(
                tree_ok,
                [base_origin, *v2_origins],
                {
                    "stub": dummy_boot,
                    "kernel_bzimage": dummy_boot,
                    "initrd": dummy_boot,
                    "kernel_release": "6.8.0-test",
                    "ukify": dummy_boot,
                },
            )
            spdx_ids = [pkg["SPDXID"] for pkg in sbom["packages"]]
            self.assertEqual(len(spdx_ids), len(set(spdx_ids)))
            check_image_sbom(tree_ok, sbom)

    def test_strict_ready_validation_sub1s_smoke_and_30s_pipe_deadlock_safety(self) -> None:
        # 1. Duplicate member_digests (len + 1) and bad helper_protocol rejected
        for bad_mode, expected_msg in (
            ("dup_member_digests", "length mismatch"),
            ("bad_helper_protocol", "helper_protocol"),
        ):
            env = FakeMultiProfileV2Environment(include_thai=False)
            try:
                env.set_control(mode=bad_mode)
                cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
                worker = speech_v2_wire.SpchV1Worker(cfg, cfg.profiles["x-asr-zh-en-ext2-r1-zh-hans"])
                with self.assertRaisesRegex(speech_v2_wire.SpchProtocolError, expected_msg):
                    worker.start()
                for pid in env.recorded_worker_pids():
                    self.assertFalse(Path(f"/proc/{pid}").exists())
            finally:
                env.cleanup()

        # 2. Sub-1s max_window_samples profile (8000 samples = 0.5 s) starts & self-smokes cleanly
        env_sub = FakeMultiProfileV2Environment(include_thai=False, mandarin_max_window_samples=8000)
        try:
            cfg_sub = speech_v2_wire.load_v2_profiles_config(env_sub.config_path)
            pool_sub = speech_v2_wire.SpeechV2Pool(cfg_sub)
            pool_sub.start_and_verify()
            try:
                self.assertTrue(pool_sub.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans"))
            finally:
                pool_sub.close()
            for pid in env_sub.recorded_worker_pids():
                self.assertFalse(Path(f"/proc/{pid}").exists())
        finally:
            env_sub.cleanup()

        # 3. 30 s (480_000 samples = 1,920,000 B f32le) decode succeeds AND hang_stdin_after_open reaps cleanly
        pcm_30s = bytes(480_000 * 2)
        env_30s = FakeMultiProfileV2Environment(include_thai=False, request_timeout_s=0.6)
        try:
            cfg_30s = speech_v2_wire.load_v2_profiles_config(env_30s.config_path)
            zh_prof = cfg_30s.profiles["x-asr-zh-en-ext2-r1-zh-hans"]
            # Direct worker: 30s ok, then hang_stdin_after_open -> SpchTimeoutError
            worker = speech_v2_wire.SpchV1Worker(cfg_30s, zh_prof)
            worker.start()
            wpid = worker.pid
            payload = worker.decode(pcm_30s, 480_000, timeout_s=3.0)
            self.assertEqual(payload["text"], "")
            env_30s.set_control(mode="hang_stdin_after_open")
            worker.decode(golden_silence_pcm(), 16000, timeout_s=2.0)
            time.sleep(0.05)
            t0 = time.monotonic()
            with self.assertRaises(speech_v2_wire.SpchTimeoutError):
                worker.decode(pcm_30s, 480_000, timeout_s=0.6)
            self.assertLess(time.monotonic() - t0, 3.0)
            worker.kill_and_reap()
            assert wpid is not None
            self.assertFalse(Path(f"/proc/{wpid}").exists())

            # Pool level: 30s hang_stdin_after_open -> V2PoolError(504) and reaps worker group
            env_30s.set_control(mode="normal")
            pool = speech_v2_wire.SpeechV2Pool(cfg_30s)
            pool.start_and_verify()
            try:
                old_pids = set(pool.qualification_stats()["worker_pids"])
                env_30s.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "hang_stdin_after_open"}})
                meta_1s = speech_v2_wire.V2RequestMeta(
                    2, "a" * 32, "x-asr-zh-en-ext2-r1-zh-hans", 16000, 16000, "token_onset",
                    hashlib.sha256(golden_silence_pcm()).hexdigest(),
                )
                pool.submit(meta_1s, zh_prof, golden_silence_pcm(), timeout_s=2.0)
                time.sleep(0.05)
                meta_30s = speech_v2_wire.V2RequestMeta(
                    2, "b" * 32, "x-asr-zh-en-ext2-r1-zh-hans", 16000, 480_000, "token_onset",
                    hashlib.sha256(pcm_30s).hexdigest(),
                )
                with self.assertRaises(speech_v2_wire.V2PoolError) as err_ctx:
                    pool.submit(meta_30s, zh_prof, pcm_30s, timeout_s=0.6)
                self.assertEqual(err_ctx.exception.status, 504)
                for pid in old_pids:
                    if pid not in pool.qualification_stats()["worker_pids"]:
                        self.assertFalse(Path(f"/proc/{pid}").exists())
            finally:
                pool.close()
            for pid in env_30s.recorded_worker_pids():
                self.assertFalse(Path(f"/proc/{pid}").exists())
        finally:
            env_30s.cleanup()

    def test_multi_profile_coexistence_fault_isolation_header_rules_and_partial_startup_cleanup(self) -> None:
        # 1. Partial startup cleanup: profile #1 opens cleanly, profile #2 opens cleanly then fails _self_smoke
        env_partial = FakeMultiProfileV2Environment(include_thai=False, startup_timeout_s=2.0)
        try:
            env_partial.set_control(
                profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "bad_smoke_payload"}}
            )
            cfg_p = speech_v2_wire.load_v2_profiles_config(env_partial.config_path)
            pool_p = speech_v2_wire.SpeechV2Pool(cfg_p)
            with self.assertRaises(speech_v2_wire.SpchProtocolError):
                pool_p.start_and_verify()
            pids = env_partial.recorded_worker_pids()
            self.assertEqual(len(pids), 2, "both profile #1 and profile #2 must have spawned before smoke failed")
            for pid in pids:
                self.assertFalse(Path(f"/proc/{pid}").exists(), f"leaked worker pid {pid} after partial startup")
        finally:
            env_partial.cleanup()

        # 2. Live multi-profile pool (Indic 15s + Thai 30s + Mandarin 30s): intake bounds, fault isolation, direct shim headers, metrics hygiene
        env = FakeMultiProfileV2Environment(max_queue=1, request_timeout_s=2.0, startup_timeout_s=3.0)
        cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
        pool = speech_v2_wire.SpeechV2Pool(cfg)
        pool.start_and_verify()
        shim = self._staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, request_timeout_s=2.0, v2_pool=pool)
        port = shim.server_address[1]
        t = threading.Thread(target=shim.serve_forever, daemon=True)
        t.start()
        try:
            self.assertTrue(shim.worker.ready.wait(10.0))

            def _post(path: str, body: bytes):
                return http_request(
                    port, "POST", path, body=body, headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}
                )

            pcm_1s = golden_silence_pcm()
            wav_1s = build_canonical_wav(pcm_1s)
            pcm_30s = bytes(480_000 * 2)
            wav_30s = build_canonical_wav(pcm_30s)
            pcm_240001 = bytes(240_001 * 2)
            wav_240001 = build_canonical_wav(pcm_240001)
            pcm_480001 = bytes(480_001 * 2)
            wav_480001 = build_canonical_wav(pcm_480001)

            # 30s succeeds on Thai & Mandarin; 240,001 rejected on Indic; 480,001 rejected on Thai & Mandarin
            for pid in ("pathumma-0.6b-ext2-r1-th", "x-asr-zh-en-ext2-r1-zh-hans"):
                st, hdrs, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_30s, profile_id=pid), wav_30s))
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["x-sol-audio-milliseconds"], "30000")
                st_hi, hdrs_hi, body_hi = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_480001, profile_id=pid), wav_480001))
                self.assertEqual(st_hi, 400)
                self.assertEqual(json.loads(body_hi)["reason"], "audio_window_too_long")
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_hi)

            st_te_hi, hdrs_te_hi, body_te_hi = _post(
                "/v2/audio/transcriptions",
                build_v2_multipart(make_meta(pcm_240001, profile_id="indic-600m-ext2-r1-te"), wav_240001),
            )
            self.assertEqual(st_te_hi, 400)
            self.assertEqual(json.loads(body_te_hi)["reason"], "audio_window_too_long")
            self.assertNotIn("x-sol-audio-milliseconds", hdrs_te_hi)

            # Fault isolation: hang Mandarin (504) while Indic, Thai, and v1 Parakeet continue serving 200 OK
            zh_hang_entered = env.root / "zh-hang.entered"
            env.set_control(
                profiles={
                    "x-asr-zh-en-ext2-r1-zh-hans": {
                        "mode": "hang_decode",
                        "gate_entered_file": str(zh_hang_entered),
                    }
                }
            )
            zh_res: list[tuple[int, dict[str, str]]] = []
            pcm_22500 = bytes(360_000 * 2)
            wav_22500 = build_canonical_wav(pcm_22500)
            zh_body_225 = build_v2_multipart(make_meta(pcm_22500, profile_id="x-asr-zh-en-ext2-r1-zh-hans"), wav_22500)

            def _call_zh_hang():
                s, h, _ = _post("/v2/audio/transcriptions", zh_body_225)
                zh_res.append((s, h))

            th_hang = threading.Thread(target=_call_zh_hang)
            th_hang.start()
            hang_dl = time.monotonic() + 5.0
            while not (zh_hang_entered.exists() and zh_hang_entered.read_text(encoding="utf-8").strip()) and time.monotonic() < hang_dl:
                time.sleep(0.01)
            self.assertTrue(zh_hang_entered.exists() and zh_hang_entered.read_text(encoding="utf-8").strip())
            # Sibling profiles & v1 still succeed while Mandarin hangs!
            st_te, _, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="indic-600m-ext2-r1-te"), wav_1s))
            st_th, _, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="pathumma-0.6b-ext2-r1-th"), wav_1s))
            st_v1, _, _ = _post("/v1/audio/transcriptions", build_v1_multipart(wav_1s))
            self.assertEqual((st_te, st_th, st_v1), (200, 200, 200))
            th_hang.join(timeout=8.0)
            self.assertEqual(zh_res[0][0], 504)
            self.assertEqual(zh_res[0][1].get("x-sol-audio-milliseconds"), "22500")

            # While Mandarin is respawning in hang_open (503 -> NO header), siblings still serve 200!
            env.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "hang_open"}})
            st_503, hdrs_503, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="x-asr-zh-en-ext2-r1-zh-hans"), wav_1s))
            self.assertEqual(st_503, 503)
            self.assertNotIn("x-sol-audio-milliseconds", hdrs_503)
            st_th2, _, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="pathumma-0.6b-ext2-r1-th"), wav_1s))
            self.assertEqual(st_th2, 200)

            # Recover Mandarin, then test 500 crash (actual 1000 ms header) and 429 queue full (NO header)
            env.set_control(profiles={})
            deadline = time.monotonic() + 8.0
            while not pool.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans") and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(pool.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans"))

            env.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "crash_decode"}})
            st_500, hdrs_500, _ = _post("/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="x-asr-zh-en-ext2-r1-zh-hans"), wav_1s))
            self.assertEqual(st_500, 500)
            self.assertEqual(hdrs_500.get("x-sol-audio-milliseconds"), "1000")
            env.set_control(profiles={})
            deadline = time.monotonic() + 8.0
            while not pool.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans") and time.monotonic() < deadline:
                time.sleep(0.05)

            # Direct shim 429 omits X-Sol-Audio-Milliseconds (deterministically gated:
            # request A enters Thai worker and blocks on release file, request B occupies
            # Thai's single queue slot, request C synchronously hits 429, then A & B release -> 200).
            th_entered = env.root / "th-429.entered"
            th_release = env.root / "th-429.release"
            env.set_control(
                profiles={
                    "pathumma-0.6b-ext2-r1-th": {
                        "gate_entered_file": str(th_entered),
                        "gate_release_file": str(th_release),
                    }
                }
            )
            th_body = build_v2_multipart(make_meta(pcm_1s, profile_id="pathumma-0.6b-ext2-r1-th"), wav_1s)
            res_a: list[tuple[int, dict[str, str]]] = []
            res_b: list[tuple[int, dict[str, str]]] = []

            def _call_th(out_list: list[tuple[int, dict[str, str]]]) -> None:
                s, h, _ = _post("/v2/audio/transcriptions", th_body)
                out_list.append((s, h))

            th_a = threading.Thread(target=_call_th, args=(res_a,))
            th_b = threading.Thread(target=_call_th, args=(res_b,))
            try:
                th_a.start()
                dl_a = time.monotonic() + 5.0
                while not (th_entered.exists() and th_entered.read_text(encoding="utf-8").strip()) and time.monotonic() < dl_a:
                    time.sleep(0.01)
                self.assertTrue(
                    th_entered.exists() and th_entered.read_text(encoding="utf-8").strip(),
                    "request A did not enter fake Thai worker before gate deadline",
                )

                th_b.start()
                dl_b = time.monotonic() + 5.0
                while pool._queues["pathumma-0.6b-ext2-r1-th"].qsize() < 1 and time.monotonic() < dl_b:
                    time.sleep(0.01)
                self.assertEqual(pool._queues["pathumma-0.6b-ext2-r1-th"].qsize(), 1)
                self.assertEqual(pool.queue_depth(), 1)

                st_429, hdrs_429, _ = _post("/v2/audio/transcriptions", th_body)
                self.assertEqual(st_429, 429)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_429)
            finally:
                env.set_control(profiles={})
                th_release.write_text("release\n", encoding="utf-8")
                th_a.join(timeout=5.0)
                if th_b.is_alive() or res_b:
                    th_b.join(timeout=5.0)
            self.assertEqual(len(res_a), 1)
            self.assertEqual(res_a[0][0], 200)
            self.assertEqual(res_a[0][1].get("x-sol-audio-milliseconds"), "1000")
            self.assertEqual(len(res_b), 1)
            self.assertEqual(res_b[0][0], 200)
            self.assertEqual(res_b[0][1].get("x-sol-audio-milliseconds"), "1000")

            # Metrics & /v1/audio/models hygiene
            mst, _, mbody = http_request(port, "GET", "/metrics")
            self.assertEqual(mst, 200)
            mtxt = mbody.decode("utf-8").lower()
            for banned in ("indic", "pathumma", "x-asr", "transducer", "zipformer", "zh-hans"):
                self.assertNotIn(banned, mtxt)
            _, _, models_body = http_request(port, "GET", "/v1/audio/models")
            self.assertEqual([item["id"] for item in json.loads(models_body)["data"]], [asr_shim.MODEL_ID])
        finally:
            shim.shutdown()
            shim.server_close()
            t.join(timeout=5.0)
            env.cleanup()


class MixedRelayDurationAccountingTest(unittest.TestCase):
    """Real RA-TLS relay duration accounting across default 15s, mixed 30s, <15s ceiling, main(), and assemble_rootfs_prod."""

    _stage_tmp: tempfile.TemporaryDirectory
    _staged_gw_v2 = None
    _staged_shim_v2 = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._stage_tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-acct-stage-")
        tree, *_ = stage_opt_in_tree(Path(cls._stage_tmp.name))
        cls._staged_gw_v2 = load_module_from_path(
            "staged_ratls_gateway_v2_acct", tree / "opt/conf-proc/ratls_gateway_v2.py"
        )
        cls._staged_shim_v2 = load_module_from_path(
            "staged_asr_shim_v2_acct", tree / "opt/conf-proc/asr_shim_v2.py"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stage_tmp.cleanup()

    def test_mixed_15s_and_30s_relay_accounting_short_failures_lower_ceiling_and_v1_zero(self) -> None:
        # Part A: Real multi-profile shim + mixed 30s gateway relay
        env = FakeMultiProfileV2Environment(max_queue=1, request_timeout_s=0.6, startup_timeout_s=3.0)
        cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
        pool = speech_v2_wire.SpeechV2Pool(cfg)
        pool.start_and_verify()
        shim = self._staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, request_timeout_s=0.6, v2_pool=pool)
        shim_port = shim.server_address[1]
        shim_t = threading.Thread(target=shim.serve_forever, daemon=True)
        shim_t.start()
        auth = FakeAuthorizer(gw_mod=self._staged_gw_v2)
        gw, gw_t = start_inprocess_gateway(
            self._staged_gw_v2, shim_port, enable_audio_v2=True, audio_v2_max_window_ms=30000, authorizer=auth
        )
        try:
            self.assertTrue(shim.worker.ready.wait(10.0))
            conn, raw = open_ratls_client(gw.server_address[1])
            try:
                expected = 0
                # 15s Indic 200 (1001 ms, 15000 ms) + 30s Thai/Mandarin 200 (22500 ms, 30000 ms)
                for pid, n_samples, ms in (
                    ("indic-600m-ext2-r1-te", 16001, 1001),
                    ("indic-600m-ext2-r1-te", 240000, 15000),
                    ("pathumma-0.6b-ext2-r1-th", 360000, 22500),
                    ("x-asr-zh-en-ext2-r1-zh-hans", 480000, 30000),
                ):
                    pcm = bytes(n_samples * 2)
                    st, hdrs, _ = send_tls_post(
                        conn, "/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm, profile_id=pid), build_canonical_wav(pcm))
                    )
                    self.assertEqual(st, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                    expected += allowance_mod.audio_units(ms, auth.policy)
                    self.assertEqual(allowance_used(gw), expected)

                # Short (1000 ms) AND long (22500 ms) Mandarin 500/504 charge actual PCM ms (NOT 30,000 ms!)
                pcm_1s = golden_silence_pcm()
                pcm_225 = bytes(360_000 * 2)
                env.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "crash_decode"}})
                st_500s, h_500s, _ = send_tls_post(
                    conn, "/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="x-asr-zh-en-ext2-r1-zh-hans"), build_canonical_wav(pcm_1s))
                )
                self.assertEqual(st_500s, 500)
                self.assertNotIn("x-sol-audio-milliseconds", h_500s)
                expected += allowance_mod.audio_units(1000, auth.policy)
                self.assertEqual(allowance_used(gw), expected)

                env.set_control(profiles={})
                dl = time.monotonic() + 8.0
                while not pool.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans") and time.monotonic() < dl:
                    time.sleep(0.05)

                env.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "hang_decode"}})
                st_504s, h_504s, _ = send_tls_post(
                    conn, "/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_1s, profile_id="x-asr-zh-en-ext2-r1-zh-hans"), build_canonical_wav(pcm_1s))
                )
                self.assertEqual(st_504s, 504)
                self.assertNotIn("x-sol-audio-milliseconds", h_504s)
                expected += allowance_mod.audio_units(1000, auth.policy)
                self.assertEqual(allowance_used(gw), expected)

                env.set_control(profiles={})
                dl = time.monotonic() + 8.0
                while not pool.is_profile_ready("x-asr-zh-en-ext2-r1-zh-hans") and time.monotonic() < dl:
                    time.sleep(0.05)

                # Queued 504 on 22.5s Thai clip -> charges actual 22,500 ms (deterministically gated)
                q504_entered = env.root / "th-q504.entered"
                q504_release = env.root / "th-q504.release"
                env.set_control(
                    profiles={
                        "pathumma-0.6b-ext2-r1-th": {
                            "gate_entered_file": str(q504_entered),
                            "gate_release_file": str(q504_release),
                        }
                    }
                )
                th_1s_body = build_v2_multipart(make_meta(pcm_1s, profile_id="pathumma-0.6b-ext2-r1-th"), build_canonical_wav(pcm_1s))
                bg = threading.Thread(
                    target=http_request,
                    args=(shim_port, "POST", "/v2/audio/transcriptions", th_1s_body, {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}),
                )
                try:
                    bg.start()
                    dl_q = time.monotonic() + 5.0
                    while not (q504_entered.exists() and q504_entered.read_text(encoding="utf-8").strip()) and time.monotonic() < dl_q:
                        time.sleep(0.01)
                    self.assertTrue(
                        q504_entered.exists() and q504_entered.read_text(encoding="utf-8").strip(),
                        "background Thai request did not enter worker before gate deadline",
                    )
                    st_q504, h_q504, _ = send_tls_post(
                        conn, "/v2/audio/transcriptions", build_v2_multipart(make_meta(pcm_225, profile_id="pathumma-0.6b-ext2-r1-th"), build_canonical_wav(pcm_225))
                    )
                    self.assertEqual(st_q504, 504)
                    self.assertNotIn("x-sol-audio-milliseconds", h_q504)
                    expected += allowance_mod.audio_units(22500, auth.policy)
                    self.assertEqual(allowance_used(gw), expected)
                finally:
                    env.set_control(profiles={})
                    q504_release.write_text("release\n", encoding="utf-8")
                    bg.join(timeout=5.0)
            finally:
                conn.close()
                raw.close()
        finally:
            gw.shutdown()
            gw.server_close()
            gw_t.join(timeout=5.0)
            shim.shutdown()
            shim.server_close()
            shim_t.join(timeout=5.0)
            env.cleanup()

        # Part B: Scripted upstream verifying default 15s, mixed 30s (fallback 15s), lower 10s (fallback 10s), v2 0-reject, and v1 0-accept
        def _run_scripted(max_ms_arg: int | None, cases: list[tuple[str, bytes, int]]) -> None:
            listener = socket.create_server(("127.0.0.1", 0))
            up_port = listener.getsockname()[1]

            def _serve() -> None:
                for _path, payload, _exp_ms in cases:
                    c, _ = listener.accept()
                    try:
                        c.settimeout(5)
                        c.recv(4096)
                        if payload:
                            c.sendall(payload)
                    finally:
                        c.close()

            st_thread = threading.Thread(target=_serve, daemon=True)
            st_thread.start()
            auth_s = FakeAuthorizer(gw_mod=self._staged_gw_v2)
            gw_s, gw_st = start_inprocess_gateway(
                self._staged_gw_v2,
                up_port,
                enable_audio_v2=True,
                audio_v2_max_window_ms=max_ms_arg,
                authorizer=auth_s,
            )
            try:
                conn, raw = open_ratls_client(gw_s.server_address[1])
                expected_u = 0
                try:
                    for path, payload, exp_ms in cases:
                        if payload:
                            _status, hdrs, _ = send_tls_post(conn, path, b"x")
                            self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                        else:
                            try:
                                send_tls_post(conn, path, b"x")
                            except (ConnectionError, SSL.Error):
                                pass
                        expected_u += allowance_mod.audio_units(exp_ms, auth_s.policy)
                        time.sleep(0.03)
                        self.assertEqual(allowance_used(gw_s), expected_u, f"max={max_ms_arg} path={path} exp_ms={exp_ms}")
                finally:
                    conn.close()
                    raw.close()
            finally:
                gw_s.shutdown()
                gw_s.server_close()
                gw_st.join(timeout=5.0)
                listener.close()
                st_thread.join(timeout=5.0)

        # Default (None -> 15000): 20000 rejected -> 15000 fallback
        _run_scripted(
            None,
            [
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 15000\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 20000\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"", 15000),
            ],
        )
        # Mixed 30000: 1..=30000 accepted; 0, missing, abc, dup, 30001, EOF -> 15000 fallback; v1 0 -> 0; v1 504 -> 330000
        _run_scripted(
            30000,
            [
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 27500\r\nContent-Length: 2\r\n\r\n{}", 27500),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 30000\r\nContent-Length: 2\r\n\r\n{}", 30000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 0\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 30001\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: abc\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 1000\r\nX-Sol-Audio-Milliseconds: 2000\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}", 15000),
                ("/v1/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 0\r\nContent-Length: 2\r\n\r\n{}", 0),
                ("/v1/audio/transcriptions", b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 2\r\n\r\n{}", 330000),
                ("/v2/audio/transcriptions", b"", 15000),
            ],
        )
        # Lower ceiling 10000: 1..=10000 accepted; 0, 12000, missing, EOF -> 10000 fallback
        _run_scripted(
            10000,
            [
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 8500\r\nContent-Length: 2\r\n\r\n{}", 8500),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 0\r\nContent-Length: 2\r\n\r\n{}", 10000),
                ("/v2/audio/transcriptions", b"HTTP/1.1 200 OK\r\nX-Sol-Audio-Milliseconds: 12000\r\nContent-Length: 2\r\n\r\n{}", 10000),
                ("/v2/audio/transcriptions", b"", 10000),
            ],
        )

    def test_gateway_cli_main_forwarding_and_negative_bounds(self) -> None:
        # 1. main() forwards --audio-v2-max-window-ms 30000 into GatewayServer
        captured: dict[str, object] = {}

        class _FakeServer:
            server_address = ("127.0.0.1", 0)

            def __init__(self, *_a, **kw):
                captured.update(kw)

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def serve_forever(self):
                raise KeyboardInterrupt()

        base_cli = [
            "ratls_gateway_v2.py",
            "--collector-command",
            "true",
            "--entitlement-url",
            "http://127.0.0.1:9/auth",
            "--metrics-port",
            "0",
        ]
        with (
            mock.patch.object(sys, "argv", [*base_cli, "--enable-audio-v2", "--audio-v2-max-window-ms", "30000"]),
            mock.patch.object(self._staged_gw_v2, "GatewayServer", _FakeServer),
            mock.patch.object(self._staged_gw_v2, "LoopbackMetricsServer", lambda *_a, **_k: mock.MagicMock()),
            mock.patch("spp_health_push.SnapshotWriter", lambda *_a, **_k: mock.MagicMock()),
        ):
            self.assertEqual(self._staged_gw_v2.main(), 0)
        self.assertIs(captured["enable_audio_v2"], True)
        self.assertEqual(captured["audio_v2_max_window_ms"], 30000)

        # 2. main() rejects --audio-v2-max-window-ms 15000 without --enable-audio-v2 AND out-of-range values
        for bad_flags, err_pat in (
            (["--audio-v2-max-window-ms", "15000"], "--enable-audio-v2"),
            (["--enable-audio-v2", "--audio-v2-max-window-ms", "0"], "1..=30000"),
            (["--enable-audio-v2", "--audio-v2-max-window-ms", "-1"], "1..=30000"),
            (["--enable-audio-v2", "--audio-v2-max-window-ms", "30001"], "1..=30000"),
        ):
            with mock.patch.object(sys, "argv", [*base_cli, *bad_flags]):
                with self.assertRaisesRegex(SystemExit, err_pat):
                    self._staged_gw_v2.main()

        # Non-int CLI value rejected by argparse
        with self.assertRaises(SystemExit) as ctx_nonint:
            self._staged_gw_v2.build_parser().parse_args(["--enable-audio-v2", "--audio-v2-max-window-ms", "abc"])
        self.assertNotEqual(ctx_nonint.exception.code, 0)

        # 3. Direct GatewayServer & unit_gateway reject bool, out-of-range, and enable_audio_v2=False with max_window_ms
        collector = self._staged_gw_v2.CommandCollector([sys.executable, str(ROOT / "test" / "fake-ratls-collector.py")], timeout=5)
        auth = FakeAuthorizer(gw_mod=self._staged_gw_v2)
        for bad_kw in (
            {"enable_audio_v2": False, "audio_v2_max_window_ms": 15000},
            {"enable_audio_v2": True, "audio_v2_max_window_ms": True},
            {"enable_audio_v2": True, "audio_v2_max_window_ms": 0},
            {"enable_audio_v2": True, "audio_v2_max_window_ms": -1},
            {"enable_audio_v2": True, "audio_v2_max_window_ms": 30001},
            {"enable_audio_v2": 1},
        ):
            with self.assertRaises(ValueError, msg=f"GatewayServer must reject {bad_kw}"):
                self._staged_gw_v2.GatewayServer(("127.0.0.1", 0), collector, auth, ("127.0.0.1", 9), 5, **bad_kw)
            with self.assertRaises(ValueError, msg=f"unit_gateway must reject {bad_kw}"):
                spp_appliance.unit_gateway("prod", **bad_kw)

    def test_assemble_rootfs_prod_single_read_gateway_wiring_and_template_check(self) -> None:
        # 1. Template check: valid strict JSON, 3 example profiles, still rejected as unpopulated template
        tpl_path = ROOT / "appliance" / "speech-v2-manifest.template.json"
        tpl_doc = speech_v2_wire.loads_strict_json(tpl_path.read_bytes())
        self.assertEqual(tpl_doc["status"], "template_replace_all_placeholders_before_build")
        self.assertEqual(
            sorted(tpl_doc["profiles"].keys()),
            ["indic-600m-ext2-r1-te", "pathumma-0.6b-ext2-r1-th", "x-asr-zh-en-ext2-r1-zh-hans"],
        )
        self.assertEqual(tpl_doc["profiles"]["pathumma-0.6b-ext2-r1-th"]["overlap_samples"], 24000)
        self.assertEqual(tpl_doc["profiles"]["pathumma-0.6b-ext2-r1-th"]["expected_vocab_size"], 2048)
        self.assertEqual(tpl_doc["profiles"]["pathumma-0.6b-ext2-r1-th"]["expected_subsampling_factor"], 8)
        self.assertEqual(
            [m["filename"] for m in tpl_doc["profiles"]["pathumma-0.6b-ext2-r1-th"]["members"] if m["role"] == "joiner_graph"],
            ["joiner.onnx"],
        )
        self.assertEqual(tpl_doc["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["overlap_samples"], 24000)
        self.assertEqual(tpl_doc["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["expected_vocab_size"], 5000)
        self.assertNotIn("expected_subsampling_factor", tpl_doc["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"])
        self.assertEqual(
            [m["filename"] for m in tpl_doc["profiles"]["x-asr-zh-en-ext2-r1-zh-hans"]["members"] if m["role"] == "joiner_graph"],
            ["joiner.int8.onnx"],
        )

        # 2. Real assemble_rootfs_prod -> real assemble_serving_rootfs -> unit_gateway across 15000, 20000, 30000 ms
        cases = [
            ("indic_15s", {"include_thai": False, "include_mandarin": False}, 15000),
            ("custom_20s", {"include_thai": False, "include_mandarin": True, "mandarin_max_window_samples": 320000}, 20000),
            ("mixed_30s", {"include_thai": True, "include_mandarin": True, "mandarin_max_window_samples": 480000}, 30000),
        ]
        for label, opts, expected_ms in cases:
            with tempfile.TemporaryDirectory(dir="/var/tmp", prefix=f"speech-v2-prodwire-{label}-") as tmpdir:
                root = Path(tmpdir)
                work = root / "work"
                work.mkdir()
                ws = root / "ws"
                manifest_path, _ = build_multi_profile_manifest(root, ws, **opts)
                repo_dir = seed_clean_git_repo(root / "repo")

                # Minimal fake base directories for assemble_serving_rootfs
                sglang_dir = root / "sglang_rootfs"
                for sub in (
                    "etc/systemd/system/multi-user.target.wants",
                    "etc/systemd/system/getty.target.wants",
                    "opt/spp",
                    "opt/conf-proc",
                    "usr/sbin",
                    "usr/bin",
                ):
                    (sglang_dir / sub).mkdir(parents=True, exist_ok=True)
                (sglang_dir / "etc/machine-id").write_text("seed\n", encoding="utf-8")
                (sglang_dir / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
                (sglang_dir / "etc/group").write_text("root:x:0:\n", encoding="utf-8")
                dummy_dirs = {}
                for key in ("ASR_OS_ROOT", "ASR_SITE", "QWEN", "PYDEPS", "COLLECTOR_SITE", "DRIVER_DEBS"):
                    d = root / key.lower()
                    d.mkdir()
                    if key != "DRIVER_DEBS":
                        (d / ".keep").write_bytes(b"k")
                    dummy_dirs[key] = d
                (sglang_dir / "usr/lib/x86_64-linux-gnu").mkdir(parents=True, exist_ok=True)
                (sglang_dir / "var/cache/ldconfig").mkdir(parents=True, exist_ok=True)
                (sglang_dir / "opt/asr-root/usr/lib/x86_64-linux-gnu").mkdir(parents=True, exist_ok=True)
                (sglang_dir / "opt/asr-root/usr/lib/x86_64-linux-gnu/libmpdec.so.2.5.1").write_bytes(b"mpdec")
                (sglang_dir / "opt/asr-root/usr/lib/x86_64-linux-gnu/libmpdec++.so.2.5.1").write_bytes(b"mpdec++")
                parakeet = root / "parakeet.nemo"
                parakeet.write_bytes(b"p")
                nft_pkg = root / "nft.deb"
                nft_pkg.write_bytes(b"n")
                paths = {
                    "SGLANG_ROOTFS": sglang_dir,
                    "PARAKEET": parakeet,
                    "NFT_PKG": nft_pkg,
                    **dummy_dirs,
                }

                def _fake_disk_run(argv: list[str], **_kwargs):
                    cmd_str = argv[-1]
                    if "cp -al " in cmd_str and str(sglang_dir) in cmd_str:
                        shutil.copytree(sglang_dir, work / "rootfs-tree", dirs_exist_ok=True)
                    return mock.Mock(returncode=0, stdout=b"", stderr=b"")

                manifest_reads = 0
                orig_read_bytes = Path.read_bytes

                def _counting_read_bytes(self_path: Path) -> bytes:
                    nonlocal manifest_reads
                    if self_path.resolve() == manifest_path.resolve():
                        manifest_reads += 1
                    return orig_read_bytes(self_path)

                with (
                    mock.patch.object(spp_appliance, "REPO", repo_dir),
                    mock.patch.object(Path, "read_bytes", _counting_read_bytes),
                    mock.patch.object(spp_appliance.spp_disk, "run", side_effect=_fake_disk_run),
                    mock.patch("sglang_patches.apply", return_value=[]),
                    mock.patch.object(spp_appliance, "install_h100_stack", return_value=[]),
                    mock.patch.object(spp_appliance, "install_prod_hardening", return_value=None),
                    mock.patch.object(spp_appliance, "smoke_imports", return_value=None),
                ):
                    tree, _origins, meta = spp_appliance.assemble_rootfs_prod(
                        work, paths, "prod", speech_v2_manifest=manifest_path, workspace=ws
                    )

                self.assertEqual(manifest_reads, 1, f"{label}: manifest must be read exactly once")
                self.assertEqual(meta["speech_v2_max_window_ms"], expected_ms)
                gw_unit = (tree / "etc/systemd/system/spp-gateway.service").read_text(encoding="utf-8")
                self.assertIn(f"--enable-audio-v2 --audio-v2-max-window-ms {expected_ms}", gw_unit)
                self.assertIn("/opt/conf-proc/ratls_gateway_v2.py ", gw_unit)
                self.assertIn("User=spp-gateway", gw_unit)
                exec_line = next(line.split("=", 1)[1] for line in gw_unit.splitlines() if line.startswith("ExecStart="))
                staged_gw_mod = load_module_from_path(f"staged_gw_prodwire_{label}", tree / "opt/conf-proc/ratls_gateway_v2.py")
                parsed = staged_gw_mod.build_parser().parse_args(shlex.split(exec_line)[2:])
                self.assertTrue(parsed.enable_audio_v2)
                self.assertEqual(parsed.audio_v2_max_window_ms, expected_ms)


class SpeechV2LosslessF32LeTest(unittest.TestCase):
    """Backward-compatible opt-in pcm_f32le wire validation, exact worker delivery, and relay accounting."""

    _stage_tmp: tempfile.TemporaryDirectory
    _staged_gw_v2 = None
    _staged_shim_v2 = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._stage_tmp = tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-f32le-stage-")
        tree, *_ = stage_opt_in_tree(Path(cls._stage_tmp.name))
        cls._staged_gw_v2 = load_module_from_path(
            "staged_ratls_gateway_v2_f32le", tree / "opt/conf-proc/ratls_gateway_v2.py"
        )
        cls._staged_shim_v2 = load_module_from_path(
            "staged_asr_shim_v2_f32le", tree / "opt/conf-proc/asr_shim_v2.py"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stage_tmp.cleanup()

    def test_golden_f32le_explicit_pcm16_exact_worker_bytes_and_negatives(self) -> None:
        env = FakeV2Environment(max_queue=2, request_timeout_s=2.0, startup_timeout_s=2.0)
        cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
        pool = speech_v2_wire.SpeechV2Pool(cfg)
        pool.start_and_verify()
        shim = self._staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, v2_pool=pool)
        port = shim.server_address[1]
        t = threading.Thread(target=shim.serve_forever, daemon=True)
        t.start()
        try:
            self.assertTrue(shim.worker.ready.wait(10.0))

            def _post_v2(body: bytes) -> tuple[int, dict[str, str], bytes]:
                return http_request(
                    port,
                    "POST",
                    "/v2/audio/transcriptions",
                    body=body,
                    headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                )

            # 1. Capture shim logs across 200 and 400 pcm_f32le traffic to enforce content-free logging.
            log_records: list[str] = []

            class _ListLogHandler(logging.Handler):
                def emit(self, record: logging.LogRecord) -> None:
                    log_records.append(self.format(record))

            log_handler = _ListLogHandler()
            log_handler.setLevel(logging.DEBUG)
            shim_logger = self._staged_shim_v2.LOG
            prev_level = shim_logger.level
            shim_logger.setLevel(logging.DEBUG)
            shim_logger.addHandler(log_handler)
            try:
                # 1a. Golden pcm_f32le exchange (8-key req -> 10-key resp, exact worker input match).
                tone_pcm = golden_tone_pcm()
                tone_wav = build_canonical_wav(tone_pcm)
                tone_f32 = speech_v2_wire.pcm16le_to_f32le(tone_pcm)
                dump_path = env.root / "worker_rx.f32le"
                env.set_control(dump_last_audio_path=str(dump_path))

                # Confirm pre-validated fast path avoids a redundant second 480k-float finiteness
                # scan inside SpeechV2Pool._worker_loop after validate_f32le_audio already checked it.
                finite_calls = 0
                orig_all_finite = speech_v2_wire._all_f32le_finite

                def _counting_all_finite(raw: bytes) -> bool:
                    nonlocal finite_calls
                    finite_calls += 1
                    return orig_all_finite(raw)

                with mock.patch.object(speech_v2_wire, "_all_f32le_finite", side_effect=_counting_all_finite):
                    st, hdrs, body = _post_v2(
                        build_v2_multipart(
                            GOLDEN_TELUGU_F32LE_EXCHANGE["request_meta"],
                            tone_f32,
                            filename="audio.f32le",
                            file_content_type="application/octet-stream",
                        )
                    )
                self.assertEqual(finite_calls, 1)
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["x-sol-audio-milliseconds"], "1000")
                self.assertEqual(json.loads(body.decode("utf-8")), GOLDEN_TELUGU_F32LE_EXCHANGE["response"]["json"])
                self.assertEqual(dump_path.read_bytes(), tone_f32)

                # 2. Explicit sample_format="pcm16_wav" echoes sample_format (10-key resp), while omitted stays 9-key.
                explicit_pcm_meta = make_meta(tone_pcm, sample_format=speech_v2_wire.SAMPLE_FORMAT_PCM16_WAV)
                st, hdrs, body = _post_v2(build_v2_multipart(explicit_pcm_meta, tone_wav))
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["x-sol-audio-milliseconds"], "1000")
                parsed_explicit = json.loads(body.decode("utf-8"))
                self.assertEqual(set(parsed_explicit.keys()), set(GOLDEN_TELUGU_EXCHANGE["response"]["json"].keys()) | {"sample_format"})
                self.assertEqual(parsed_explicit["sample_format"], "pcm16_wav")
                self.assertEqual(parsed_explicit["audio_sha256"], explicit_pcm_meta["audio_sha256"])

                st, _, legacy_body = _post_v2(build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], tone_wav))
                self.assertEqual(st, 200)
                parsed_legacy = json.loads(legacy_body.decode("utf-8"))
                self.assertNotIn("sample_format", parsed_legacy)
                self.assertEqual(parsed_legacy, GOLDEN_TELUGU_EXCHANGE["response"]["json"])

                # 3. Continuous non-PCM16 resampled values, overshoot (>1.0 / <-1.0), -0.0, subnormals, max finite
                #    survive bit-for-bit identically into SPCH v1 worker stdin.
                edge_samples = [
                    0.0,
                    -0.0,
                    0.12345679,
                    -0.8765432,
                    1.00104,
                    -1.00104,
                    struct.unpack("<f", struct.pack("<I", 0x00000001))[0],  # min positive subnormal
                    struct.unpack("<f", struct.pack("<I", 0x80000001))[0],  # min negative subnormal
                    struct.unpack("<f", struct.pack("<I", 0x7F7FFFFF))[0],  # max finite positive
                    struct.unpack("<f", struct.pack("<I", 0xFF7FFFFF))[0],  # max finite negative
                ] + [0.0] * 15_990
                edge_f32 = struct.pack(f"<{len(edge_samples)}f", *edge_samples)
                edge_meta = make_f32le_meta(edge_f32, req_id="11111111111111111111111111111111")
                st, hdrs, body = _post_v2(
                    build_v2_multipart(
                        edge_meta,
                        edge_f32,
                        filename="audio.f32le",
                        file_content_type="application/octet-stream",
                    )
                )
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["x-sol-audio-milliseconds"], "1000")
                parsed_edge = json.loads(body.decode("utf-8"))
                self.assertEqual(parsed_edge["sample_format"], "pcm_f32le")
                self.assertEqual(parsed_edge["audio_sha256"], edge_meta["audio_sha256"])
                self.assertEqual(dump_path.read_bytes(), edge_f32)

                # 4. Exact 15s (240,000 samples = 960,000 B) pcm_f32le window succeeds within MAX_V2_REQUEST_BYTES.
                full_15s_f32 = struct.pack("<f", 0.33333334) * 240_000
                full_15s_body = build_v2_multipart(
                    make_f32le_meta(full_15s_f32, req_id="22222222222222222222222222222222"),
                    full_15s_f32,
                    filename="audio.f32le",
                    file_content_type="application/octet-stream",
                )
                self.assertLess(len(full_15s_body), speech_v2_wire.MAX_V2_REQUEST_BYTES)
                st, hdrs, _ = _post_v2(full_15s_body)
                self.assertEqual(st, 200)
                self.assertEqual(hdrs["x-sol-audio-milliseconds"], "15000")
                self.assertEqual(hashlib.sha256(dump_path.read_bytes()).hexdigest(), hashlib.sha256(full_15s_f32).hexdigest())

                # 5. Exhaustive negative matrix (zero worker calls admitted for rejected requests).
                completed_before = pool.qualification_stats()["completed"]
                valid_nan_q = struct.pack("<I", 0x7FC00000)
                valid_nan_s = struct.pack("<I", 0x7F800001)
                valid_nan_neg = struct.pack("<I", 0xFFC00001)
                valid_pinf = struct.pack("<I", 0x7F800000)
                valid_ninf = struct.pack("<I", 0xFF800000)
                tail_nan = struct.pack("<f", 0.25) * 15_999 + valid_nan_q
                over_15s_f32 = bytes(240_001 * 4)

                neg_cases: list[tuple[dict, bytes, str]] = [
                    # Unsupported string sample_format values
                    (make_f32le_meta(edge_f32, sample_format="pcm24"), edge_f32, "sample_format_unsupported"),
                    (make_f32le_meta(edge_f32, sample_format="wav_f32"), edge_f32, "sample_format_unsupported"),
                    (make_f32le_meta(edge_f32, sample_format=""), edge_f32, "sample_format_unsupported"),
                    (make_f32le_meta(edge_f32, sample_format="PCM_F32LE"), edge_f32, "sample_format_unsupported"),
                    # Non-string sample_format values
                    (make_f32le_meta(edge_f32, sample_format=None), edge_f32, "invalid_meta"),
                    (make_f32le_meta(edge_f32, sample_format=1), edge_f32, "invalid_meta"),
                    (make_f32le_meta(edge_f32, sample_format=True), edge_f32, "invalid_meta"),
                    (make_f32le_meta(edge_f32, sample_format=["pcm_f32le"]), edge_f32, "invalid_meta"),
                    # Empty / non-multiple-of-4 byte lengths
                    (make_f32le_meta(edge_f32, samples_len=1), b"", "invalid_audio"),
                    (make_f32le_meta(edge_f32, samples_len=1), b"\x00", "invalid_audio"),
                    (make_f32le_meta(edge_f32, samples_len=1), b"\x00\x00\x00", "invalid_audio"),
                    (make_f32le_meta(edge_f32, samples_len=1), b"\x00\x00\x00\x00\x00", "invalid_audio"),
                    # Sample count / window cap mismatches
                    (make_f32le_meta(edge_f32, samples_len=len(edge_samples) - 1), edge_f32, "samples_len_mismatch"),
                    (make_f32le_meta(over_15s_f32), over_15s_f32, "audio_window_too_long"),
                    (make_f32le_meta(over_15s_f32, samples_len=240_000), over_15s_f32, "audio_window_too_long"),
                    # Digest mismatch MUST fire before finiteness check
                    (make_f32le_meta(valid_nan_q, audio_sha256="0" * 64), valid_nan_q, "audio_digest_mismatch"),
                    # Validly-hashed non-finite floats rejected at intake
                    (make_f32le_meta(valid_nan_q), valid_nan_q, "invalid_audio"),
                    (make_f32le_meta(valid_nan_s), valid_nan_s, "invalid_audio"),
                    (make_f32le_meta(valid_nan_neg), valid_nan_neg, "invalid_audio"),
                    (make_f32le_meta(valid_pinf), valid_pinf, "invalid_audio"),
                    (make_f32le_meta(valid_ninf), valid_ninf, "invalid_audio"),
                    (make_f32le_meta(tail_nan), tail_nan, "invalid_audio"),
                    # Cross-format confusion rejected unambiguously
                    (make_meta(tone_pcm), tone_f32, "invalid_audio"),
                    (make_meta(tone_pcm, sample_format="pcm16_wav"), tone_f32, "invalid_audio"),
                    (make_meta(tone_pcm, sample_format="pcm_f32le"), tone_wav, "samples_len_mismatch"),
                    (
                        make_meta(tone_pcm, sample_format="pcm_f32le", samples_len=len(tone_wav) // 4),
                        tone_wav,
                        "audio_digest_mismatch",
                    ),
                ]
                for meta, payload, expected_reason in neg_cases:
                    st, _, resp = _post_v2(
                        build_v2_multipart(
                            meta,
                            payload,
                            filename="audio.f32le",
                            file_content_type="application/octet-stream",
                        )
                    )
                    self.assertEqual(st, 400, f"expected 400 {expected_reason}, got {st} {resp}")
                    self.assertEqual(json.loads(resp)["reason"], expected_reason)

                self.assertEqual(pool.qualification_stats()["completed"], completed_before)

                # 6. Direct SpchV1Worker.decode defense-in-depth rejects empty / non-finite / bad-len / bad-format.
                worker = speech_v2_wire.SpchV1Worker(cfg, cfg.profiles["indic-600m-ext2-r1-te"])
                with self.assertRaises(ValueError):
                    worker.decode(b"", 0, timeout_s=1.0, sample_format="pcm_f32le")
                with self.assertRaises(ValueError):
                    worker.decode(b"", -1, timeout_s=1.0, sample_format="pcm_f32le")
                with self.assertRaises(ValueError):
                    worker.decode(valid_nan_q, 1, timeout_s=1.0, sample_format="pcm_f32le")
                with self.assertRaises(ValueError):
                    worker.decode(edge_f32, len(edge_samples) + 1, timeout_s=1.0, sample_format="pcm_f32le")
                with self.assertRaises(ValueError):
                    worker.decode(edge_f32, len(edge_samples), timeout_s=1.0, sample_format="pcm24")
                with self.assertRaises(ValueError):
                    worker.decode(
                        edge_f32,
                        len(edge_samples),
                        timeout_s=1.0,
                        sample_format="pcm_f32le",
                        verified_f32le_sha256="not-a-sha256",
                    )

                # 7. Closed /metrics allowlist & non-derivability: exact metric names, allowed outcome labels,
                #    and combined aggregate ok/rejected counts with zero format breakdown.
                mst, _, mbody = http_request(port, "GET", "/metrics")
                self.assertEqual(mst, 200)
                mtxt = mbody.decode("utf-8")
                allowed_metric_names = {
                    "spp_asr_requests_total",
                    "spp_asr_audio_seconds_total",
                    "spp_asr_device_audio_seconds_total",
                    "spp_asr_batches_total",
                    "spp_asr_batched_requests_total",
                    "spp_asr_inference_seconds_total",
                    "spp_asr_queue_depth",
                    "spp_asr_ready",
                }
                allowed_outcomes = {"ok", "rejected", "too_large", "backpressure", "not_ready", "timeout", "error"}
                outcome_counts: dict[str, int] = {}
                for line in mtxt.splitlines():
                    if not line or line.startswith("#"):
                        continue
                    series, raw_val = line.split(" ", 1)
                    if "{" in series:
                        name, label_part = series.split("{", 1)
                        self.assertTrue(label_part.endswith("}"), line)
                        label_body = label_part[:-1]
                        self.assertIn(name, allowed_metric_names, line)
                        if name == "spp_asr_requests_total":
                            self.assertTrue(label_body.startswith('outcome="') and label_body.endswith('"'), line)
                            outcome = label_body[len('outcome="'):-1]
                            self.assertIn(outcome, allowed_outcomes, line)
                            outcome_counts[outcome] = int(raw_val)
                        else:
                            self.assertEqual(name, "spp_asr_device_audio_seconds_total", line)
                    else:
                        self.assertIn(series, allowed_metric_names, line)
                # 5 successful v2 requests (3 pcm_f32le + 2 pcm16_wav) aggregated indistinguishably in outcome="ok".
                self.assertEqual(outcome_counts.get("ok"), 5)
                self.assertEqual(outcome_counts.get("rejected"), len(neg_cases))
                mtxt_lower = mtxt.lower()
                for banned in ("sample_format", "pcm_f32le", "pcm16_wav", "f32le", "indic", "telugu"):
                    self.assertNotIn(banned, mtxt_lower)
            finally:
                shim_logger.removeHandler(log_handler)
                shim_logger.setLevel(prev_level)

            # 8. Captured shim logs (from 400 rejections) carry zero format, reason, or language leakage.
            self.assertEqual(len(log_records), len(neg_cases))
            for entry in log_records:
                lower = entry.lower()
                for banned in ("sample_format", "pcm_f32le", "pcm16_wav", "f32le", "indic", "telugu", "unsupported"):
                    self.assertNotIn(banned, lower, f"leaked token in shim log: {entry!r}")
        finally:
            shim.shutdown()
            shim.server_close()
            t.join(timeout=5.0)
            env.cleanup()

    def test_f32le_30s_within_2mib_and_relay_duration_accounting_parity(self) -> None:
        env = FakeMultiProfileV2Environment(max_queue=1, request_timeout_s=1.0, startup_timeout_s=3.0)
        cfg = speech_v2_wire.load_v2_profiles_config(env.config_path)
        pool = speech_v2_wire.SpeechV2Pool(cfg)
        pool.start_and_verify()
        shim = self._staged_shim_v2.create_server(("127.0.0.1", 0), StubV1Transcriber, request_timeout_s=1.0, v2_pool=pool)
        shim_port = shim.server_address[1]
        shim_t = threading.Thread(target=shim.serve_forever, daemon=True)
        shim_t.start()
        auth = FakeAuthorizer(gw_mod=self._staged_gw_v2)
        gw, gw_t = start_inprocess_gateway(
            self._staged_gw_v2, shim_port, enable_audio_v2=True, audio_v2_max_window_ms=30000, authorizer=auth
        )
        try:
            self.assertTrue(shim.worker.ready.wait(10.0))
            conn, raw = open_ratls_client(gw.server_address[1])
            try:
                expected = 0
                # 15s Indic (240k samples = 960,000 B) and 30s Thai/Mandarin (480k samples = 1,920,000 B <= 2 MiB)
                for pid, n_samples, ms in (
                    ("indic-600m-ext2-r1-te", 240_000, 15000),
                    ("pathumma-0.6b-ext2-r1-th", 480_000, 30000),
                    ("x-asr-zh-en-ext2-r1-zh-hans", 480_000, 30000),
                ):
                    f32 = struct.pack("<f", 0.12345679) * n_samples
                    body = build_v2_multipart(
                        make_f32le_meta(f32, profile_id=pid),
                        f32,
                        filename="audio.f32le",
                        file_content_type="application/octet-stream",
                    )
                    self.assertLess(len(body), speech_v2_wire.MAX_V2_REQUEST_BYTES)
                    st, hdrs, resp_bytes = send_tls_post(conn, "/v2/audio/transcriptions", body)
                    self.assertEqual(st, 200)
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                    resp_obj = json.loads(resp_bytes.decode("utf-8"))
                    self.assertEqual(resp_obj["sample_format"], "pcm_f32le")
                    self.assertEqual(resp_obj["samples_len"], n_samples)
                    expected += allowance_mod.audio_units(ms, auth.policy)
                    self.assertEqual(allowance_used(gw), expected)

                # Chargeable 500 on 22.5s pcm_f32le charges actual 22,500 ms (identical to pcm16_wav).
                f32_225 = struct.pack("<f", -0.12345679) * 360_000
                env.set_control(profiles={"x-asr-zh-en-ext2-r1-zh-hans": {"mode": "crash_decode"}})
                st_500, hdrs_500, _ = send_tls_post(
                    conn,
                    "/v2/audio/transcriptions",
                    build_v2_multipart(
                        make_f32le_meta(f32_225, profile_id="x-asr-zh-en-ext2-r1-zh-hans"),
                        f32_225,
                        filename="audio.f32le",
                        file_content_type="application/octet-stream",
                    ),
                )
                self.assertEqual(st_500, 500)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_500)
                expected += allowance_mod.audio_units(22500, auth.policy)
                self.assertEqual(allowance_used(gw), expected)

                # /v1/audio/transcriptions still succeeds on the same RA-TLS channel.
                tone_wav = build_canonical_wav(golden_tone_pcm())
                st_v1, hdrs_v1, body_v1 = send_tls_post(conn, "/v1/audio/transcriptions", build_v1_multipart(tone_wav))
                self.assertEqual(st_v1, 200)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs_v1)
                self.assertEqual(json.loads(body_v1)["text"], "parakeet stub.")
                expected += allowance_mod.audio_units(1000, auth.policy)
                self.assertEqual(allowance_used(gw), expected)
            finally:
                conn.close()
                raw.close()
        finally:
            gw.shutdown()
            gw.server_close()
            gw_t.join(timeout=5.0)
            shim.shutdown()
            shim.server_close()
            shim_t.join(timeout=5.0)
            env.cleanup()


if __name__ == "__main__":
    unittest.main()
