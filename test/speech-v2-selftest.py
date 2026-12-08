#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Self-test for speech v2 wire contract, SPCH v1 worker pool, real relay
allowance bounds, operational-visibility non-derivability, and opt-in appliance
staging (stdlib + repo venv only; zero hardware required)."""

from __future__ import annotations

import ast
import hashlib
import hmac
import http.client
import io
import json
import logging
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "appliance"))

from cryptography import x509  # noqa: E402
from OpenSSL import SSL  # noqa: E402

import allowance as allowance_mod  # noqa: E402
import asr_shim  # noqa: E402
import ratls_gateway  # noqa: E402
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
        # Read latest mode dynamically so tests can trigger timeout/crash/delay cleanly.
        ctrl = json.loads(open(ctrl_path, "r", encoding="utf-8").read())
        mode = ctrl.get("mode", "normal")
        if mode == "hang_stdin_after_open":
            # Stop reading stdin completely to verify non-deadlocking 960 KiB writer.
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

        # Re-read mode right after frame receipt too.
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
            # Mirror solstone-core-speech-wire's skip_serializing_if = "Option::is_none"
            # by omitting null confidence on SPCH v1; speech_v2_wire normalizes to null on HTTP v2.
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


def build_v2_multipart(meta: dict | bytes, wav_bytes: bytes, *, extra_fields: dict[str, bytes] | None = None) -> bytes:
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


def make_meta(pcm: bytes, *, profile_id: str = "indic-600m-ext2-r1-te", req_id: str = "0123456789abcdef0123456789abcdef", **overrides) -> dict:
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

    def __init__(self, *, max_queue: int = 4, request_timeout_s: float = 5.0, startup_timeout_s: float = 5.0, mode: str = "normal") -> None:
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

    def cleanup(self) -> None:
        self._tmp.cleanup()


class FakeAuthorizer:
    def __init__(self, policy: allowance_mod.Policy | None = None) -> None:
        self.policy = policy or allowance_mod.Policy(
            daily=10_000_000,
            cooldown_ms=1,
            audio_per_second=100,
            max_inflight=4,
        )

    def authorize(self, credential: str) -> allowance_mod.Authorization:
        if credential != "valid-cred":
            raise ratls_gateway.EntitlementRejectedError("bad credential")
        return allowance_mod.Authorization(journal="journal-test-1", policy=self.policy)


def allowance_used(gw: ratls_gateway.GatewayServer, journal: str = "journal-test-1") -> int:
    key = hmac.new(gw.allowance._key, journal.encode("ascii"), hashlib.sha256).digest()
    state = gw.allowance._states.get(key)
    return 0 if state is None else state.used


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


def send_tls_post(conn: SSL.Connection, path: str, body: bytes, *, content_type: str | None = None, connection: str = "keep-alive") -> tuple[int, dict[str, str], bytes]:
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
    audio_port: int,
    *,
    enable_audio_v2: bool,
    authorizer: FakeAuthorizer | None = None,
) -> tuple[ratls_gateway.GatewayServer, threading.Thread]:
    collector = ratls_gateway.CommandCollector(
        [sys.executable, str(ROOT / "test" / "fake-ratls-collector.py")],
        timeout=15,
    )
    # Dummy default upstream port (not used in audio tests)
    server = ratls_gateway.GatewayServer(
        ("127.0.0.1", 0),
        collector,
        authorizer or FakeAuthorizer(),
        ("127.0.0.1", 9),
        socket_timeout=15,
        audio_upstream=("127.0.0.1", audio_port),
        enable_audio_v2=enable_audio_v2,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class Python310AndHygieneTest(unittest.TestCase):
    def test_runtime_modules_parse_under_python_310_ast(self) -> None:
        banned_311_attrs = {"UTC", "StrEnum", "Self", "tomllib"}
        for name in ("speech_v2_wire.py", "asr_shim.py", "ratls_gateway.py"):
            src = (ROOT / name).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=name, feature_version=(3, 10))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], banned_311_attrs)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], banned_311_attrs)
                    for alias in node.names:
                        self.assertNotIn(alias.name, banned_311_attrs)
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, banned_311_attrs)

    def test_speech_v2_wire_imports_strict_stdlib_plus_strict_wav_only(self) -> None:
        allowed = set(sys.stdlib_module_names) | {"strict_wav"}
        tree = ast.parse((ROOT / "speech_v2_wire.py").read_text(encoding="utf-8"), filename="speech_v2_wire.py")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".")[0], allowed)

    def test_v2_constants_match_across_gateway_shim_and_wire(self) -> None:
        self.assertEqual(ratls_gateway.MAX_AUDIO_V2_BODY_BYTES, asr_shim.MAX_V2_REQUEST_BYTES)
        self.assertEqual(asr_shim.MAX_V2_REQUEST_BYTES, speech_v2_wire.MAX_V2_REQUEST_BYTES)
        self.assertEqual(ratls_gateway.MAX_AUDIO_V2_FALLBACK_MS, speech_v2_wire.MAX_V2_WINDOW_MS)
        self.assertEqual(speech_v2_wire.MAX_V2_WINDOW_MS, 15000)


class SpeechV2EndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        self.env = FakeV2Environment(max_queue=2, request_timeout_s=1.5, startup_timeout_s=1.5)
        cfg = speech_v2_wire.load_v2_profiles_config(self.env.config_path)
        self.pool = speech_v2_wire.SpeechV2Pool(cfg)
        self.pool.start_and_verify()
        self.shim = asr_shim.create_server(("127.0.0.1", 0), StubV1Transcriber, v2_pool=self.pool)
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

    def _shim_post(self, path: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.shim_port, timeout=10)
        try:
            hdrs = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}
            if headers:
                hdrs.update(headers)
            conn.request("POST", path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def _shim_get(self, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.shim_port, timeout=10)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_golden_telugu_and_silence_exchanges_and_spch_lockstep(self) -> None:
        # 1. Golden Telugu fixture
        tone_pcm = golden_tone_pcm()
        tone_wav = build_canonical_wav(tone_pcm)
        meta = GOLDEN_TELUGU_EXCHANGE["request_meta"]
        status, headers, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta, tone_wav))
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-sol-audio-milliseconds"], "1000")
        self.assertEqual(json.loads(body.decode("utf-8")), GOLDEN_TELUGU_EXCHANGE["response"]["json"])

        # 2. Golden silence fixture
        sil_pcm = golden_silence_pcm()
        sil_wav = build_canonical_wav(sil_pcm)
        s_meta = GOLDEN_SILENCE_EXCHANGE["request_meta"]
        status, headers, body = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(s_meta, sil_wav))
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-sol-audio-milliseconds"], "1000")
        self.assertEqual(json.loads(body.decode("utf-8")), GOLDEN_SILENCE_EXCHANGE["response"]["json"])

        # 3. /v1/audio/models MUST remain Parakeet-only
        m_status, m_body = self._shim_get("/v1/audio/models")
        self.assertEqual(m_status, 200)
        model_ids = [item["id"] for item in json.loads(m_body)["data"]]
        self.assertEqual(model_ids, [asr_shim.MODEL_ID])

        # 4. SPCH DecodeResponseHeader mismatch fails closed (500) and respawns cleanly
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

        # Co-resident hi.int8.onnx exists on disk, but MUST be refused with zero worker calls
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

        # Extra multipart field -> invalid_multipart
        st, _, resp = self._shim_post(
            "/v2/audio/transcriptions",
            build_v2_multipart(make_meta(tone_pcm), tone_wav, extra_fields={"extra": b"1"}),
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(resp)["reason"], "invalid_multipart")

        # Missing Content-Length -> 411; oversize > 2 MiB -> 413 without reading body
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

    def test_metrics_non_derivability_and_content_free_logs(self) -> None:
        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        asr_shim.LOG.addHandler(handler)
        try:
            # 2 v1 requests + 2 v2 requests + several v2 errors
            wav = build_canonical_wav(golden_tone_pcm())
            for _ in range(2):
                st, _, _ = self._shim_post("/v1/audio/transcriptions", build_v1_multipart(wav))
                self.assertEqual(st, 200)
                st, _, _ = self._shim_post(
                    "/v2/audio/transcriptions",
                    build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], wav),
                )
                self.assertEqual(st, 200)
            # Trigger v2 400 error
            st, _, _ = self._shim_post(
                "/v2/audio/transcriptions",
                build_v2_multipart(make_meta(golden_tone_pcm(), profile_id="indic-600m-ext2-r1-hi"), wav),
            )
            self.assertEqual(st, 400)
        finally:
            asr_shim.LOG.removeHandler(handler)

        m_status, m_body = self._shim_get("/metrics")
        self.assertEqual(m_status, 200)
        metrics_text = m_body.decode("utf-8")
        self.assertNotIn("v2", metrics_text.lower())
        self.assertNotIn("indic", metrics_text.lower())
        self.assertNotIn("ఈ", metrics_text)

        allowed_outcomes = {"ok", "rejected", "too_large", "not_ready", "backpressure", "timeout", "error"}
        ok_count = None
        batched_count = None
        for line in metrics_text.splitlines():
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

        # 1 inflight + 2 queued + 1 overflow -> at least one 429
        for _ in range(4):
            t = threading.Thread(target=_call)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=10.0)
        self.assertIn(429, results)
        self.assertGreaterEqual(self.pool.qualification_stats()["queue_full"], 1)

        # Queued client disconnect skipped before worker execution:
        # Hold slot 0 busy, enqueue a second socket and immediately close it.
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
        # 15.0 s payload = 240,000 samples -> 960,000 bytes f32le (>> 64 KiB Linux pipe buffer).
        pcm_15s = bytes(240_000 * 2)
        wav_15s = build_canonical_wav(pcm_15s)
        meta_15s = make_meta(pcm_15s)
        old_pids = list(self.pool.qualification_stats()["worker_pids"])
        self.assertEqual(len(old_pids), 1)
        old_pid = old_pids[0]

        # Worker stops reading stdin -> writer thread MUST NOT deadlock, timeout -> 504 + reap
        self.env.set_control(mode="hang_stdin_after_open")
        # Trigger one normal decode first so worker loops around and enters hang_stdin_after_open
        self.env.set_control(mode="hang_decode")
        t0 = time.monotonic()
        st, _, resp = self._shim_post("/v2/audio/transcriptions", build_v2_multipart(meta_15s, wav_15s))
        elapsed = time.monotonic() - t0
        self.assertEqual(st, 504)
        self.assertEqual(json.loads(resp)["reason"], "request_timeout")
        self.assertLess(elapsed, 6.0)
        self.assertFalse(Path(f"/proc/{old_pid}").exists(), "timed-out worker must be reaped")

        # Parakeet v1 stays 200 OK while v2 worker respawns
        v1_st, _, _ = self._shim_post("/v1/audio/transcriptions", build_v1_multipart(build_canonical_wav(golden_silence_pcm())))
        self.assertEqual(v1_st, 200)

        # Wait for respawn under normal mode (even if the first respawn self-smoke
        # raced with hang_decode, startup_timeout_s=1.5s reaps it and retries cleanly).
        self.env.set_control(mode="normal")
        deadline = time.monotonic() + 8.0
        while not self.pool.is_profile_ready("indic-600m-ext2-r1-te") and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.pool.is_profile_ready("indic-600m-ext2-r1-te"))
        self.assertGreaterEqual(self.pool.qualification_stats()["restarted"], 1)

        # Also prove 960 KiB stdin-blocked write itself times out cleanly without deadlock!
        env_pipe = FakeV2Environment(request_timeout_s=0.6)
        try:
            cfg_pipe = speech_v2_wire.load_v2_profiles_config(env_pipe.config_path)
            worker = speech_v2_wire.SpchV1Worker(cfg_pipe, cfg_pipe.profiles["indic-600m-ext2-r1-te"])
            worker.start()
            wpid = worker.pid
            env_pipe.set_control(mode="hang_stdin_after_open")
            # Wake loop once on small decode, wait? Better: worker re-reads mode at top of loop
            # right after ReadyResponse; wait 50ms then send 15s (960 KiB) while worker sleeps 30s without reading!
            # Actually worker already blocked on read_frame before we flipped mode; run one tiny decode first
            # while mode is still normal? No — flip mode BEFORE small decode so next iteration hits hang_stdin_after_open!
            env_pipe.set_control(mode="normal")
            worker.decode(golden_silence_pcm(), 16000, timeout_s=2.0)
            # Now worker is back at top of loop? Wait — it already read control.json and blocked in read_frame.
            # Instead, send a decode while mode="hang_stdin_after_open" is set BEFORE decode completes:
            env_pipe.set_control(mode="hang_stdin_after_open")
            worker.decode(golden_silence_pcm(), 16000, timeout_s=2.0)
            time.sleep(0.05)  # Worker now looped to top, saw hang_stdin_after_open, sleeping 30s without reading stdin!
            t0 = time.monotonic()
            with self.assertRaises(speech_v2_wire.SpchTimeoutError):
                worker.decode(pcm_15s, 240_000, timeout_s=0.6)
            self.assertLess(time.monotonic() - t0, 3.0)
            worker.kill_and_reap()
            assert wpid is not None
            self.assertFalse(Path(f"/proc/{wpid}").exists())
        finally:
            env_pipe.cleanup()

        # Startup hang fails closed within startup_timeout_s and reaps child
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


class RealRelayAndAllowanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.env = FakeV2Environment(max_queue=2, request_timeout_s=0.8)
        cfg = speech_v2_wire.load_v2_profiles_config(self.env.config_path)
        self.pool = speech_v2_wire.SpeechV2Pool(cfg)
        self.pool.start_and_verify()
        self.shim = asr_shim.create_server(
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

    def test_default_gateway_returns_404_for_v2_without_opening_upstream(self) -> None:
        gw, gw_thread = start_inprocess_gateway(self.shim_port, enable_audio_v2=False)
        try:
            conn, raw = open_ratls_client(gw.server_address[1])
            try:
                wav = build_canonical_wav(golden_tone_pcm())
                body = build_v2_multipart(GOLDEN_TELUGU_EXCHANGE["request_meta"], wav)
                st, _, resp = send_tls_post(conn, "/v2/audio/transcriptions", body)
                self.assertEqual(st, 404)
                self.assertEqual(json.loads(resp), {"error": "not found"})
                self.assertEqual(self.pool.qualification_stats()["completed"], 0)
            finally:
                conn.close()
                raw.close()
        finally:
            gw.shutdown()
            gw.server_close()
            gw_thread.join(timeout=5.0)

    def test_real_relay_v2_allowance_fractional_timeout_retry_overlap_and_v1_coexistence(self) -> None:
        auth = FakeAuthorizer()
        gw, gw_thread = start_inprocess_gateway(self.shim_port, enable_audio_v2=True, authorizer=auth)
        try:
            conn, raw = open_ratls_client(gw.server_address[1])
            try:
                # 1. Fractional milliseconds: 16,001 samples = 1000.0625 ms -> ceil 1001 ms, header stripped
                pcm_frac = bytes(16001 * 2)
                wav_frac = build_canonical_wav(pcm_frac)
                body_frac = build_v2_multipart(make_meta(pcm_frac), wav_frac)
                st, hdrs, resp = send_tls_post(conn, "/v2/audio/transcriptions", body_frac)
                self.assertEqual(st, 200)
                self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                expected_units = allowance_mod.audio_units(1001, auth.policy)
                used = allowance_used(gw)
                self.assertEqual(used, expected_units)

                # 2. Oversize > 2 MiB rejected 413 at gateway without charging allowance or touching shim
                oversize_hdr = (
                    f"POST /v2/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                    f"Authorization: Bearer valid-cred\r\n"
                    f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n"
                    f"Content-Length: {ratls_gateway.MAX_AUDIO_V2_BODY_BYTES + 1}\r\n"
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

                # 3. Overlapping 25.0s recording: window 1 = 15.0s (240,000 samples) + window 2 = 11.5s (184,000 samples)
                # Unique duration = 25,000 ms; accounted duration = 15,000 + 11,500 = 26,500 ms.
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

                # 4. V2 timeout (504) -> bounded at 15,000 ms (NEVER 330,000 ms!)
                self.env.set_control(mode="hang_decode")
                st, _, resp = send_tls_post(
                    conn,
                    "/v2/audio/transcriptions",
                    build_v2_multipart(GOLDEN_SILENCE_EXCHANGE["request_meta"], build_canonical_wav(golden_silence_pcm())),
                )
                self.assertEqual(st, 504)
                expected_units += allowance_mod.audio_units(15_000, auth.policy)
                self.assertEqual(allowance_used(gw), expected_units)

                # 5. V2 503 while respawning -> 0 allowance units; then 200 charges actual ms
                self.env.set_control(mode="hang_open")
                st_503, _, _ = send_tls_post(
                    conn,
                    "/v2/audio/transcriptions",
                    build_v2_multipart(GOLDEN_SILENCE_EXCHANGE["request_meta"], build_canonical_wav(golden_silence_pcm())),
                )
                self.assertEqual(st_503, 503)
                self.assertEqual(allowance_used(gw), expected_units)

                # 6. Concurrent v1 Parakeet request succeeds on same attested keep-alive channel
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

    def test_gateway_caps_malformed_v2_duration_and_preserves_v1_330s_fallback(self) -> None:
        # Custom raw loopback upstream returning scripted responses to test relay fallback edge cases.
        scripted: list[bytes] = [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: 99999\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: abc\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sol-Audio-Milliseconds: 1000\r\nX-Sol-Audio-Milliseconds: 2000\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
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
        auth = FakeAuthorizer()
        gw, gw_thread = start_inprocess_gateway(up_port, enable_audio_v2=True, authorizer=auth)
        try:
            conn, raw = open_ratls_client(gw.server_address[1])
            expected = 0
            try:
                # 4 v2 calls (99999, abc, duplicate, 500) -> each capped at 15,000 ms
                for _ in range(4):
                    _st, hdrs, _ = send_tls_post(conn, "/v2/audio/transcriptions", b"x")
                    self.assertNotIn("x-sol-audio-milliseconds", hdrs)
                    expected += allowance_mod.audio_units(15_000, auth.policy)
                # 5th call is v1 504 -> must STILL fall back to 330,000 ms!
                st_v1, _, _ = send_tls_post(conn, "/v1/audio/transcriptions", b"x")
                self.assertEqual(st_v1, 504)
                expected += allowance_mod.audio_units(330_000, auth.policy)
                # 6th call is v2 upstream EOF -> bounded at 15,000 ms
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


class OptInApplianceRecipeTest(unittest.TestCase):
    def test_default_prod_invariants_unchanged(self) -> None:
        self.assertNotIn("speech_v2_wire.py", spp_appliance.RUNTIME_SOURCE)
        self.assertIn("speech_v2_wire.py", spp_appliance.SPEECH_V2_RUNTIME_SOURCE)
        self.assertNotIn("--enable-audio-v2", spp_appliance.unit_gateway("prod"))
        self.assertNotIn("--v2-profiles-config", spp_appliance.unit_asr("prod"))
        self.assertIn("--enable-audio-v2", spp_appliance.unit_gateway("prod", enable_audio_v2=True))
        self.assertIn(
            "--v2-profiles-config /etc/spp/speech-v2-profiles.json",
            spp_appliance.unit_asr("prod", speech_v2_config="/etc/spp/speech-v2-profiles.json"),
        )
        # Non-prod stage must reject --speech-v2-manifest loudly
        with self.assertRaises(SystemExit):
            spp_appliance.main(["--stage", "1a", "--speech-v2-manifest", "x.json"])

    def test_opt_in_staging_hardening_standalone_sbom_and_negatives(self) -> None:
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="speech-v2-app-") as tmpdir:
            root = Path(tmpdir)
            ws = root / "ws"
            tree = root / "tree"
            fake_repo = root / "repo"
            ws.mkdir()
            tree.mkdir()
            fake_repo.mkdir()

            # Build tiny clean git repo tracking speech_v2_wire.py
            (fake_repo / "speech_v2_wire.py").write_bytes((ROOT / "speech_v2_wire.py").read_bytes())
            subprocess.run(["git", "init", "-q", str(fake_repo)], check=True)
            subprocess.run(["git", "-C", str(fake_repo), "add", "speech_v2_wire.py"], check=True)
            subprocess.run(
                ["git", "-C", str(fake_repo), "-c", "user.email=t@solstone.app", "-c", "user.name=T", "commit", "-qm", "init"],
                check=True,
            )

            # Template must be rejected
            with self.assertRaises(SystemExit):
                spp_appliance.verify_and_stage_speech_v2(
                    tree,
                    ROOT / "appliance" / "speech-v2-manifest.template.json",
                    ws,
                    repo=fake_repo,
                )

            # Create valid workspace artifacts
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

            cfg_rel, origins, meta = spp_appliance.verify_and_stage_speech_v2(
                tree, manifest_path, ws, repo=fake_repo
            )
            self.assertEqual(cfg_rel, "/etc/spp/speech-v2-profiles.json")
            self.assertEqual(meta["speech_v2_profiles"], ["indic-600m-ext2-r1-te"])
            self.assertEqual((tree / "opt/spp/speech-worker/solstone-speech-worker").stat().st_mode & 0o777, 0o555)
            self.assertEqual((tree / "opt/spp/models/speech-v2/indic-600m-ext2-r1-te/te.int8.onnx").stat().st_mode & 0o777, 0o444)

            # Standalone SBOM without rootfs-base-files catch-all!
            dummy_boot_file = root / "boot-stub"
            dummy_boot_file.write_bytes(b"boot")
            sbom = generate_image_sbom(
                tree,
                origins,
                {
                    "stub": dummy_boot_file,
                    "kernel_bzimage": dummy_boot_file,
                    "initrd": dummy_boot_file,
                    "kernel_release": "6.8.0-test",
                    "ukify": dummy_boot_file,
                },
            )
            spdx_ids = [pkg["SPDXID"] for pkg in sbom["packages"]]
            self.assertEqual(len(spdx_ids), len(set(spdx_ids)), "duplicate SPDXID in SBOM")
            check_image_sbom(tree, sbom)

            # Verify harden_service_identities preserves v2 ExecStart flags AND hardening
            (tree / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
            (tree / "etc/group").write_text("root:x:0:\n")
            (tree / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
            (tree / "etc/systemd/system/spp-gateway.service").write_text(
                spp_appliance.unit_gateway("prod", enable_audio_v2=True)
            )
            (tree / "etc/systemd/system/spp-asr.service").write_text(
                spp_appliance.unit_asr("prod", speech_v2_config=cfg_rel)
            )
            (tree / "etc/systemd/system/sglang.service").write_text(spp_appliance.unit_sglang("prod"))
            spp_appliance.harden_service_identities(tree)
            asr_unit = (tree / "etc/systemd/system/spp-asr.service").read_text()
            gw_unit = (tree / "etc/systemd/system/spp-gateway.service").read_text()
            self.assertIn("User=spp-asr", asr_unit)
            self.assertIn("NoNewPrivileges=yes", asr_unit)
            self.assertIn("CapabilityBoundingSet=", asr_unit)
            self.assertIn("--v2-profiles-config /etc/spp/speech-v2-profiles.json", asr_unit)
            self.assertIn("User=spp-gateway", gw_unit)
            self.assertIn("--enable-audio-v2", gw_unit)

            # Negative controls: disabled profile (hi), parent symlink, tampered digest, profile traversal
            bad_disabled = json.loads(json.dumps(manifest_obj))
            bad_disabled["profiles"]["indic-600m-ext2-r1-hi"] = dict(
                bad_disabled["profiles"]["indic-600m-ext2-r1-te"], enabled=False
            )
            (root / "bad_disabled.json").write_text(json.dumps(bad_disabled))
            with self.assertRaises(SystemExit):
                spp_appliance.verify_and_stage_speech_v2(root / "t1", root / "bad_disabled.json", ws, repo=fake_repo)

            bad_trav = json.loads(json.dumps(manifest_obj))
            bad_trav["profiles"]["../escape"] = bad_trav["profiles"].pop("indic-600m-ext2-r1-te")
            (root / "bad_trav.json").write_text(json.dumps(bad_trav))
            with self.assertRaises(SystemExit):
                spp_appliance.verify_and_stage_speech_v2(root / "t2", root / "bad_trav.json", ws, repo=fake_repo)

            (ws / "linkdir").symlink_to(ws / "m")
            bad_sym = json.loads(json.dumps(manifest_obj))
            bad_sym["profiles"]["indic-600m-ext2-r1-te"]["notice"]["path"] = "linkdir/NOTICE.txt"
            (root / "bad_sym.json").write_text(json.dumps(bad_sym))
            with self.assertRaises(SystemExit):
                spp_appliance.verify_and_stage_speech_v2(root / "t3", root / "bad_sym.json", ws, repo=fake_repo)

            bad_sha = json.loads(json.dumps(manifest_obj))
            bad_sha["worker"]["binary"]["sha256"] = "f" * 64
            (root / "bad_sha.json").write_text(json.dumps(bad_sha))
            with self.assertRaises(SystemExit):
                spp_appliance.verify_and_stage_speech_v2(root / "t4", root / "bad_sha.json", ws, repo=fake_repo)


if __name__ == "__main__":
    unittest.main()
