#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Opt-in speech v2 ASR sidecar entrypoint extending ``asr_shim``.

Subclasses ``asr_shim.AsrHandler`` and ``asr_shim.AsrServer`` to serve
``POST /v2/audio/transcriptions`` through ``speech_v2_wire`` alongside the
unchanged v1 Parakeet endpoints. Staged into ``/opt/conf-proc/`` only when
an appliance build explicitly enables ``--speech-v2-manifest``.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import signal
import socket
import threading
from typing import Any, Callable

import asr_shim
import speech_v2_wire
from strict_wav import CANONICAL_SAMPLE_RATE

LOG = asr_shim.LOG

# canonical 15s-30s v2 window WAV is ~480 KB-960 KB; allow metadata + multipart framing
MAX_V2_REQUEST_BYTES = 2 * 1024 * 1024

_V2_ERROR_OUTCOMES = {
    429: "backpressure",
    503: "not_ready",
    504: "timeout",
    500: "error",
}


class SpeechV2AsrHandler(asr_shim.AsrHandler):
    """Extends ``asr_shim.AsrHandler`` with opt-in ``/v2/audio/transcriptions``."""

    server: "SpeechV2AsrServer"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/metrics" and self.server.v2_pool is not None:
            worker = self.server.worker
            v2_depth = self.server.v2_pool.queue_depth()
            body = self.server.metrics.render(
                worker.queue.qsize() + v2_depth, worker.ready.is_set()
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def _client_disconnected(self) -> bool:
        try:
            peeked = self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
            return peeked == b""
        except BlockingIOError:
            return False
        except OSError:
            return True

    def _handle_v2_post(self) -> None:
        v2_pool = self.server.v2_pool
        if v2_pool is None:
            self._send_json(404, {"error": "not found"})
            return

        metrics = self.server.metrics
        length_header = self.headers.get("Content-Length")
        if length_header is None or not length_header.strip().isdigit():
            metrics.record_outcome("rejected")
            self._send_json(
                411,
                speech_v2_wire.v2_error_payload("invalid_meta", "content-length required"),
                close=True,
            )
            return
        length = int(length_header)
        if length > MAX_V2_REQUEST_BYTES:
            metrics.record_outcome("too_large")
            self._send_json(413, {"error": "request exceeds maximum size"}, close=True)
            return
        body = self.rfile.read(length)
        if len(body) != length:
            metrics.record_outcome("rejected")
            self._send_json(
                400,
                speech_v2_wire.v2_error_payload("invalid_multipart", "truncated request body"),
            )
            return
        content_type = self.headers.get("Content-Type", "")
        boundary_match = re.search(
            r'multipart/form-data;.*boundary="?([^";,\s]+)"?', content_type
        )
        if not boundary_match:
            metrics.record_outcome("rejected")
            self._send_json(
                400,
                speech_v2_wire.v2_error_payload("invalid_multipart", "expected multipart/form-data"),
            )
            return
        try:
            fields = asr_shim.parse_multipart(body, boundary_match.group(1).encode("latin-1"))
        except asr_shim.MultipartReject:
            metrics.record_outcome("rejected")
            LOG.info("rejected multipart (%d bytes)", length)
            self._send_json(
                400,
                speech_v2_wire.v2_error_payload("invalid_multipart", "invalid multipart request"),
            )
            return
        try:
            meta, profile, pcm_data, sample_count = speech_v2_wire.validate_v2_request(
                fields, v2_pool.profiles
            )
        except speech_v2_wire.V2RequestReject as exc:
            metrics.record_outcome("rejected")
            LOG.info("rejected request (%d bytes)", length)
            self._send_json(exc.status, speech_v2_wire.v2_error_payload(exc.reason, exc.message))
            return

        duration_ms = (sample_count * 1000 + CANONICAL_SAMPLE_RATE - 1) // CANONICAL_SAMPLE_RATE
        try:
            response_bytes, decode_elapsed = v2_pool.submit(
                meta,
                profile,
                pcm_data,
                cancelled=self._client_disconnected,
            )
        except speech_v2_wire.V2PoolError as exc:
            if exc.status == 499:
                metrics.record_outcome("rejected")
                self.close_connection = True
                return
            metrics.record_outcome(_V2_ERROR_OUTCOMES.get(exc.status, "error"))
            extra: dict[str, str] = {}
            if exc.retry_after:
                extra["Retry-After"] = exc.retry_after
            if exc.status in (500, 504):
                # Loopback-only duration evidence stripped by the gateway before
                # replying to the client; ensures chargeable failures account
                # actual validated PCM duration rather than an arbitrary cap.
                extra["X-Sol-Audio-Milliseconds"] = str(duration_ms)
            self._send_json(
                exc.status,
                speech_v2_wire.v2_error_payload(exc.reason, exc.message),
                extra_headers=extra or None,
            )
            return

        audio_seconds = sample_count / CANONICAL_SAMPLE_RATE
        metrics.record_batch(1, decode_elapsed)
        metrics.record_outcome("ok")
        metrics.record_audio(audio_seconds, self.headers.get("x-sol-device"))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.send_header("X-Sol-Audio-Milliseconds", str(duration_ms))
        self.end_headers()
        self.wfile.write(response_bytes)

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/v2/audio/transcriptions":
            self._handle_v2_post()
            return
        super().do_POST()


class SpeechV2AsrServer(asr_shim.AsrServer):
    """Extends ``asr_shim.AsrServer`` with an optional isolated speech v2 pool."""

    def __init__(
        self,
        address: tuple[str, int],
        worker: asr_shim.BatchWorker,
        metrics: asr_shim.Metrics,
        request_timeout_s: float,
        *,
        inherited_socket: socket.socket | None = None,
        v2_pool: Any = None,
    ) -> None:
        self.v2_pool = v2_pool
        super().__init__(
            address,
            worker,
            metrics,
            request_timeout_s,
            inherited_socket=inherited_socket,
        )
        self.RequestHandlerClass = SpeechV2AsrHandler

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            if self.v2_pool is not None:
                self.v2_pool.close()


def create_server(
    address: tuple[str, int],
    transcriber_factory: Callable[[], Any],
    *,
    max_batch: int = asr_shim.MAX_BATCH_HARD_CAP,
    batch_window_s: float = 0.10,
    max_queue: int = 64,
    request_timeout_s: float = 120.0,
    v2_pool: Any = None,
) -> SpeechV2AsrServer:
    metrics = asr_shim.Metrics()
    worker = asr_shim.BatchWorker(
        transcriber_factory, metrics, max_batch, batch_window_s, max_queue
    )
    server = SpeechV2AsrServer(address, worker, metrics, request_timeout_s, v2_pool=v2_pool)
    worker.start()
    return server


def build_parser() -> argparse.ArgumentParser:
    parser = asr_shim.build_parser()
    parser.add_argument(
        "--v2-profiles-config",
        default=None,
        help="opt-in JSON config pinning speech v2 worker and enabled profiles",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if args.max_batch > asr_shim.MAX_BATCH_HARD_CAP:
        raise SystemExit(f"--max-batch is capped at {asr_shim.MAX_BATCH_HARD_CAP} (locked)")
    if args.skip_cc_gate:
        LOG.warning("CC-PRODUCTION gate SKIPPED — dev/test mode only")
    else:
        asr_shim.check_cc_production()
        LOG.info("CC gate passed: ON / PRODUCTION")
    asr_shim.verify_model_sha256(args.model_path, args.model_sha256)
    LOG.info("model artifact sha256 verified")

    v2_pool = None
    if args.v2_profiles_config:
        v2_config = speech_v2_wire.load_v2_profiles_config(args.v2_profiles_config)
        v2_pool = speech_v2_wire.SpeechV2Pool(v2_config)
        v2_pool.start_and_verify()

    def factory() -> asr_shim.NemoTranscriber:
        return asr_shim.NemoTranscriber(args.model_path, bf16=not args.no_bf16)

    try:
        server = create_server(
            (args.host, args.port),
            factory,
            max_batch=args.max_batch,
            batch_window_s=args.batch_window_s,
            max_queue=args.max_queue,
            request_timeout_s=args.request_timeout_s,
            v2_pool=v2_pool,
        )
    except BaseException:
        if v2_pool is not None:
            v2_pool.close()
        raise

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_sigterm)
    host, port = server.server_address[:2]
    print(json.dumps({"event": "listening", "host": host, "port": port}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
