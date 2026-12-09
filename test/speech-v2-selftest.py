#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Self-test for speech v2 wire contract, SPCH v1 worker pool, real relay
allowance bounds, operational-visibility non-derivability, default production
staging parity, and opt-in appliance staging (stdlib + repo venv only; zero
hardware required)."""

from __future__ import annotations

import ast
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import io
import json
import logging
import os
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

# Baseline production appliance staging invariants (pinned against reviewed baseline).
BASELINE_RUNTIME_SOURCE = (
    "LICENSE",
    "allowance.py",
    "asr_shim.py",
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
BASELINE_SMOKE_BASE = [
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
]
BASELINE_SMOKE_CHECKS = [
    BASELINE_SMOKE_BASE
    + [
        "PYTHONPATH=/opt/asr-site-packages:/opt/conf-proc",
        "LD_LIBRARY_PATH=/opt/asr-libs",
        "/opt/asr-root/usr/bin/python3.10",
        "-c",
        "import _decimal, lhotse, nemo.collections.asr, asr_shim",
    ],
    BASELINE_SMOKE_BASE
    + [
        "PYTHONPATH=/opt/conf-proc:/opt/spp/pydeps",
        "/usr/bin/python3",
        "-c",
        "import OpenSSL, cryptography, ratls_gateway, ratls_status_proofs; ratls_status_proofs.Collateral()",
    ],
    BASELINE_SMOKE_BASE
    + [
        "PYTHONPATH=/opt/spp/collector-site",
        "SPP_NVIDIA_VERIFIER_SRC=/opt/spp/collector-site",
        "/usr/bin/python3",
        "-c",
        "import sys; sys.path.insert(0, '/opt/conf-proc'); import ratls_collector as c; c._vendor_import(); c._amd_verifier()",
    ],
    BASELINE_SMOKE_BASE
    + [
        "USER=root",
        "XDG_CACHE_HOME=/run/.cache",
        "HF_HOME=/run/hf",
        "TORCHINDUCTOR_CACHE_DIR=/run/inductor",
        "TRITON_CACHE_DIR=/run/triton",
        "OUTLINES_CACHE_DIR=/run/outlines",
        "/usr/bin/python3",
        "-c",
        "import sglang.launch_server",
    ],
]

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

    profile_id = hdr["profile_id"]
    ready = {
        "protocol_version": 1,
        "helper_protocol": "speech-worker-v1",
        "profile_id": profile_id,
        "adapter": hdr["adapter"],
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
        "member_digests": hdr["members"],
        "pid": os.getpid(),
    }
    write_frame(stdout, KIND_READY, ready)

    tone_f32_sha = ctrl["tone_f32_sha256"]
    silence_f32_sha = ctrl["silence_f32_sha256"]
    golden_payload = ctrl["golden_payload"]

    while True:
        ctrl = json.loads(open(ctrl_path, "r", encoding="utf-8").read())
        mode = ctrl.get("mode", "normal")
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
        mode = ctrl.get("mode", "normal")
        delay_s = float(ctrl.get("delay_s", 0.0))
        if delay_s > 0:
            time.sleep(delay_s)

        if mode == "hang_decode":
            time.sleep(30)
            return 0
        if mode == "crash_decode":
            sys.exit(9)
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
    meta: dict | bytes, wav_bytes: bytes, *, extra_fields: dict[str, bytes] | None = None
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
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="audio.wav"\r\n'
            f"Content-Type: audio/wav\r\n\r\n"
        ).encode("ascii")
        + wav_bytes
        + b"\r\n",
    ]
    for name, value in (extra_fields or {}).items():
        parts.append(
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode("ascii")
            + value
            + b"\r\n"
        )
    return b"".join(parts) + f"--{BOUNDARY}--\r\n".encode("ascii")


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
        self.assertNotIn("MAX_AUDIO_V2_FALLBACK_MS", gw_base_consts)
        self.assertNotIn("MAX_V2_REQUEST_BYTES", shim_base_consts)

        # Opt-in derived gateway, subclass shim, and wire module stay in lockstep.
        self.assertEqual(gw_v2_consts["MAX_AUDIO_V2_BODY_BYTES"], shim_v2_consts["MAX_V2_REQUEST_BYTES"])
        self.assertEqual(shim_v2_consts["MAX_V2_REQUEST_BYTES"], wire_consts["MAX_V2_REQUEST_BYTES"])
        self.assertEqual(gw_v2_consts["MAX_AUDIO_V2_FALLBACK_MS"], wire_consts["MAX_V2_WINDOW_MS"])
        self.assertEqual(wire_consts["MAX_V2_WINDOW_MS"], 15000)


class DefaultProdParityAndFour404SurfacesTest(unittest.TestCase):
    def test_literal_baseline_default_staging_parity(self) -> None:
        self.assertEqual(spp_appliance.RUNTIME_SOURCE, BASELINE_RUNTIME_SOURCE)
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
        self.assertEqual(recorded_calls, BASELINE_SMOKE_CHECKS)

        # Default build-id formula matches baseline identically for None and empty dict.
        rev = "4dbae896151c0616b04e0d4f31c1cef389f8504c"
        expected_build_id = hashlib.sha256(f"{rev}\0prod".encode("ascii")).hexdigest()
        self.assertEqual(spp_appliance.compute_build_id(rev, "prod"), expected_build_id)
        self.assertEqual(spp_appliance.compute_build_id(rev, "prod", {}), expected_build_id)

        # Default parsers reject opt-in speech v2 flags.
        with self.assertRaises(SystemExit) as gw_ctx:
            ratls_gateway.build_parser().parse_args(["--enable-audio-v2"])
        self.assertNotEqual(gw_ctx.exception.code, 0)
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

                # 5. V2 timeout (504) -> bounded at 15,000 ms (NEVER 330,000 ms!)
                self.env.set_control(mode="hang_decode")
                st, _, _resp = send_tls_post(conn, "/v2/audio/transcriptions", sil_body)
                self.assertEqual(st, 504)
                expected_units += allowance_mod.audio_units(15_000, auth.policy)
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


if __name__ == "__main__":
    unittest.main()
