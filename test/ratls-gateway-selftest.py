#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""No-hardware contract and live TLS gateway self-test."""

from __future__ import annotations

import io
from email.message import Message
import json
import hashlib
import http.server
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from cryptography import x509
from OpenSSL import SSL, crypto


def _require_ec_capable_pyopenssl() -> None:
    """Fail fast, with one clear message, instead of 16 cryptic per-test
    SSL EOF errors.

    Every live-handshake test in this file depends on the gateway's server
    process generating an EC key (`ratls_gateway.py`'s `_tls_context`) and
    converting it via `OpenSSL.crypto.PKey.from_cryptography_key()`. That
    conversion only accepts RSA/DSA keys before pyOpenSSL 23.3 and raises
    `TypeError: Unsupported key type` for EC keys, which the gateway's
    handler (by design, so collector/evidence diagnostics never reach the
    log) reports only as `reason=internal_error` -- the client then sees a
    bare `SSL routines: unexpected eof while reading` with no indication
    the cause is version skew, not TLS/port/hardware contention.

    This repo's own requirements.txt already pins `pyOpenSSL>=23.2,<27`;
    a bare system interpreter (no project `.venv`, and on the spp-engine
    box specifically, not the deployed service's `gwenv`) commonly carries
    an older distro-packaged pyOpenSSL instead. Verified 2026-09-01: distro
    pyOpenSSL 21.0.0 fails every RoutedRelayTest/RatlsGatewayTest live
    handshake this way; `gwenv`'s pinned pyOpenSSL 26.2.0 passes all 28.
    """
    try:
        major, minor = (int(part) for part in OpenSSL_version.split(".")[:2])
    except (ValueError, IndexError):
        return
    if (major, minor) < (23, 2):
        raise RuntimeError(
            f"pyOpenSSL {OpenSSL_version} lacks EC key support in "
            "PKey.from_cryptography_key() (added 23.3; this repo pins "
            ">=23.2,<27 in requirements.txt) -- every live RA-TLS handshake "
            "test below will fail with a misleading 'unexpected eof while "
            "reading'. Run this suite with the project's pinned "
            "interpreter, e.g. `.venv/bin/python` per README.md's "
            "Development section, or (on a host already running the "
            "deployed service) its service venv -- not the bare system "
            "python3."
        )


import OpenSSL as _OpenSSL_module  # noqa: E402

OpenSSL_version = _OpenSSL_module.__version__
_require_ec_capable_pyopenssl()


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asr_shim import DEVICE_LABEL_RE  # noqa: E402
from ratls_contract import (  # noqa: E402
    COMPOSITE_EVIDENCE_OID,
    EXPORTER_BYTES,
    EXPORTER_CONTEXT_DOMAIN,
    EXPORTER_LABEL,
    EXPORTER_PROOF_PATH,
    OWNER_NONCE_BYTES,
    PREFACE_MAGIC,
    CompositeEvidence,
    ExporterProof,
)
from ratls_gateway import (  # noqa: E402
    MAX_AUDIO_BODY_BYTES,
    CollectorError,
    CommandCollector,
    EntitlementRejectedError,
    EntitlementUnavailableError,
    PortalEntitlementAuthorizer,
)
from spp_health import HEALTH_PROBE_ENTITLEMENT, admit_gateway, probe_gateway  # noqa: E402


TEST_ENTITLEMENT = "test-entitlement-token"
TEST_JOURNAL = "J" * 43
AUTHORIZATION_LINE = f"Authorization: Bearer {TEST_ENTITLEMENT}\r\n".encode()


def _assert_no_authorization_header(test_case: unittest.TestCase, headers: dict[str, str]) -> None:
    for key in headers:
        test_case.assertNotEqual(key.lower(), "authorization")


class EntitlementAuthority:
    def __init__(
        self,
        accepted_token: str = TEST_ENTITLEMENT,
        response_status: int | None = None,
    ) -> None:
        authority = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                authority.requests.append(dict(self.headers.items()))
                authorized = (
                    self.path == "/spp/authorize"
                    and self.headers.get("X-Sol-Entitlement") == accepted_token
                )
                self.send_response(response_status or (204 if authorized else 401))
                self.send_header("Cache-Control", "no-store")
                if authorized:
                    self.send_header("X-Sol-SPP-Journal", TEST_JOURNAL)
                self.end_headers()

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.requests: list[dict[str, str]] = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def recv_http(connection: SSL.Connection) -> tuple[bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        data.extend(connection.recv(4096))
    head, body = bytes(data).split(b"\r\n\r\n", 1)
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.lower() == b"content-length":
            length = int(value.strip())
    while len(body) < length:
        body += connection.recv(length - len(body))
    return head, body[:length]


class Upstream:
    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.request = b""
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def run(self) -> None:
        conn, _ = self.listener.accept()
        with conn:
            self.request = conn.recv(4096)
            response = b'{"status":"ok"}'
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(response)}\r\nConnection: close\r\n\r\n".encode()
                + response
            )
        self.listener.close()


class GatewayProcess:
    def __init__(
        self,
        upstream_port: int,
        audio_upstream_port: int | None = None,
        authority: EntitlementAuthority | None = None,
        channel_lifetime: float | None = None,
        channel_force_close_grace: float | None = None,
        socket_timeout: float | None = None,
        admission_timeout: float | None = None,
    ) -> None:
        self.authority = authority or EntitlementAuthority()
        self.owns_authority = authority is None
        command = [
            sys.executable,
            str(ROOT / "ratls_gateway.py"),
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            "0",
            "--metrics-port",
            "0",
            "--upstream-port",
            str(upstream_port),
            "--collector-command",
            f"{sys.executable} {ROOT / 'test/fake-ratls-collector.py'}",
            "--entitlement-url",
            f"http://127.0.0.1:{self.authority.port}/spp/authorize",
        ]
        if audio_upstream_port is not None:
            command += ["--audio-upstream-port", str(audio_upstream_port)]
        if channel_lifetime is not None:
            command += ["--channel-lifetime-seconds", str(channel_lifetime)]
        if channel_force_close_grace is not None:
            command += [
                "--channel-force-close-grace-seconds",
                str(channel_force_close_grace),
            ]
        if socket_timeout is not None:
            command += ["--socket-timeout", str(socket_timeout)]
        if admission_timeout is not None:
            command += ["--admission-timeout-seconds", str(admission_timeout)]
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.process.stdout is not None
        ready = json.loads(self.process.stdout.readline())
        self.port = ready["port"]

    def close(self) -> None:
        self.process.terminate()
        self.process.communicate(timeout=5)
        if self.owns_authority:
            self.authority.close()


class RecordingUpstream:
    """Loop-accepting HTTP upstream that records every request it serves."""

    def __init__(self, response_body: bytes = b'{"status":"ok"}', chunked: bool = False) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.response_body = response_body
        self.chunked = chunked
        self.requests: list[tuple[bytes, bytes]] = []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with conn:
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                if b"\r\n\r\n" not in data:
                    continue
                head, body = bytes(data).split(b"\r\n\r\n", 1)
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.lower() == b"content-length":
                        length = int(value.strip())
                while len(body) < length:
                    chunk = conn.recv(length - len(body))
                    if not chunk:
                        break
                    body += chunk
                self.requests.append((head, body[:length]))
                if self.chunked:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                        b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                    )
                    for piece in (self.response_body[:4], self.response_body[4:]):
                        conn.sendall(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
                    conn.sendall(b"0\r\n\r\n")
                else:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(self.response_body)}\r\n".encode()
                        + b"Connection: keep-alive\r\n\r\n"
                        + self.response_body
                    )

    def close(self) -> None:
        self.listener.close()


def admitted_connection(
    gateway_port: int, nonce: bytes
) -> tuple[SSL.Connection, socket.socket]:
    """Run the full two-phase client admission dance; return the open channel."""
    import hashlib

    raw = socket.create_connection(("127.0.0.1", gateway_port), timeout=10)
    raw.sendall(PREFACE_MAGIC + nonce)
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    context.set_min_proto_version(SSL.TLS1_3_VERSION)
    context.set_max_proto_version(SSL.TLS1_3_VERSION)
    context.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
    connection = SSL.Connection(context, raw)
    connection.setblocking(1)
    connection.set_connect_state()
    connection.set_tlsext_host_name(b"spp-engine")
    connection.do_handshake()
    peer = connection.get_peer_certificate().to_cryptography()
    extension = peer.extensions.get_extension_for_oid(
        x509.ObjectIdentifier(COMPOSITE_EVIDENCE_OID)
    )
    evidence = CompositeEvidence.from_der(extension.value.value)
    exporter_context = hashlib.sha256(
        EXPORTER_CONTEXT_DOMAIN + nonce + hashlib.sha256(evidence.tls_spki_der).digest()
    ).digest()
    connection.export_keying_material(EXPORTER_LABEL, EXPORTER_BYTES, exporter_context)
    connection.sendall(
        f"GET {EXPORTER_PROOF_PATH} HTTP/1.1\r\nHost: spp-engine\r\n"
        "Content-Length: 0\r\n\r\n".encode()
    )
    proof_head, proof_body = recv_http(connection)
    assert b"200 OK" in proof_head
    ExporterProof.from_der(proof_body)
    return connection, raw


class _FakeAuthorizeResponse:
    """A context-manager stand-in for `http.client.HTTPResponse` carrying only
    the one field `authorize()` reads."""

    def __init__(self, status: int, body: bytes = b"") -> None:
        self.status = status
        self.body = body
        self.headers = Message()
        self.headers["X-Sol-SPP-Journal"] = TEST_JOURNAL

    def read(self, *_args: object, **_kwargs: object) -> bytes:
        return self.body

    def __enter__(self) -> "_FakeAuthorizeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False


class PortalEntitlementAuthorizerDetailTest(unittest.TestCase):
    """Unit coverage for the `authorizer_unavailable` detail split (cto-41):
    every branch of `PortalEntitlementAuthorizer.authorize()` that used to
    collapse into one reason must tag a distinct, fixed `.detail` token."""

    def setUp(self) -> None:
        self.authorizer = PortalEntitlementAuthorizer(
            "https://portal.example/spp/authorize", timeout=5
        )

    def _stub_open(self, effect) -> None:
        self.authorizer.opener.open = lambda *_a, **_k: effect()  # type: ignore[method-assign]

    def _assert_detail(self, exc_to_raise: BaseException, expected_detail: str) -> None:
        def _raise() -> None:
            raise exc_to_raise

        self._stub_open(_raise)
        with self.assertRaises(EntitlementUnavailableError) as ctx:
            self.authorizer.authorize("cred")
        self.assertEqual(ctx.exception.detail, expected_detail)

    def test_204_success_admits(self) -> None:
        self._stub_open(lambda: _FakeAuthorizeResponse(204))
        result = self.authorizer.authorize("cred")
        self.assertEqual(result.journal, TEST_JOURNAL)
        self.assertIsNone(result.policy)

    def test_invalid_authorization_metadata_fails_with_fixed_detail(self) -> None:
        for values in ([], ["private-malformed-value"], [TEST_JOURNAL, TEST_JOURNAL]):
            response = _FakeAuthorizeResponse(204)
            del response.headers["X-Sol-SPP-Journal"]
            for value in values:
                response.headers["X-Sol-SPP-Journal"] = value
            self._stub_open(lambda: response)
            with self.assertRaises(EntitlementUnavailableError) as ctx:
                self.authorizer.authorize("cred")
            self.assertEqual(ctx.exception.detail, "status")
            self.assertEqual(str(ctx.exception), "invalid authorization metadata")

    def test_bare_timeout_classifies_as_timeout(self) -> None:
        self._assert_detail(TimeoutError("timed out"), "timeout")

    def test_wrapped_timeout_classifies_as_timeout(self) -> None:
        self._assert_detail(urllib.error.URLError(TimeoutError("timed out")), "timeout")

    def test_dns_failure_classifies_as_dns(self) -> None:
        self._assert_detail(
            urllib.error.URLError(socket.gaierror(socket.EAI_NONAME, "Name not known")),
            "dns",
        )

    def test_tls_failure_classifies_as_tls(self) -> None:
        self._assert_detail(urllib.error.URLError(ssl.SSLError("handshake failure")), "tls")

    def test_connection_refused_classifies_as_connect(self) -> None:
        self._assert_detail(urllib.error.URLError(ConnectionRefusedError("refused")), "connect")

    def test_unexpected_success_status_classifies_as_status(self) -> None:
        def _raising_read(*_args: object, **_kwargs: object) -> bytes:
            raise AssertionError("response body must not be read")

        fake_resp = _FakeAuthorizeResponse(200, body=b'{"not":"empty"}')
        fake_resp.read = _raising_read  # type: ignore[method-assign]
        self._stub_open(lambda: fake_resp)
        with self.assertRaises(EntitlementUnavailableError) as ctx:
            self.authorizer.authorize("cred")
        self.assertEqual(ctx.exception.detail, "status")

    def test_302_redirect_raises_status_without_following(self) -> None:
        call_count = 0

        def _raise_redirect(*_a: object, **_k: object) -> _FakeAuthorizeResponse:
            nonlocal call_count
            call_count += 1
            raise urllib.error.HTTPError(
                "https://portal.example/spp/authorize",
                302,
                "Found",
                {"Location": "https://portal.example/login"},
                io.BytesIO(b""),
            )

        self.authorizer.opener.open = _raise_redirect  # type: ignore[method-assign]
        with self.assertRaises(EntitlementUnavailableError) as ctx:
            self.authorizer.authorize("cred")
        self.assertEqual(ctx.exception.detail, "status")
        self.assertEqual(call_count, 1)

    def test_http_error_outside_401_403_classifies_as_status(self) -> None:
        self._assert_detail(
            urllib.error.HTTPError("https://portal.example", 500, "err", {}, io.BytesIO(b"")),
            "status",
        )

    def test_401_still_raises_rejected_not_unavailable(self) -> None:
        def _raise() -> None:
            raise urllib.error.HTTPError("https://portal.example", 401, "err", {}, io.BytesIO(b""))

        self._stub_open(_raise)
        with self.assertRaises(EntitlementRejectedError):
            self.authorizer.authorize("cred")

    def test_403_raises_rejected_not_unavailable(self) -> None:
        def _raise() -> None:
            raise urllib.error.HTTPError("https://portal.example", 403, "err", {}, io.BytesIO(b""))

        self._stub_open(_raise)
        with self.assertRaises(EntitlementRejectedError):
            self.authorizer.authorize("cred")


class RatlsGatewayTest(unittest.TestCase):
    def test_health_probe_requires_portal_backed_entitlement_rejection(self) -> None:
        upstream = Upstream()
        gateway = GatewayProcess(upstream.port)
        try:
            self.assertEqual(
                probe_gateway("127.0.0.1", gateway.port, timeout=10),
                {"admitted": True},
            )
            self.assertEqual(upstream.request, b"")
            self.assertEqual(len(gateway.authority.requests), 1)
            self.assertEqual(
                gateway.authority.requests[0].get("X-Sol-Entitlement"),
                HEALTH_PROBE_ENTITLEMENT,
            )
            _assert_no_authorization_header(self, gateway.authority.requests[0])
        finally:
            gateway.close()
            upstream.listener.close()

    def test_health_client_completes_real_two_phase_admission(self) -> None:
        upstream = Upstream()
        upstream.start()
        gateway = GatewayProcess(upstream.port)
        try:
            connection, raw, _http = admit_gateway(
                "127.0.0.1", gateway.port, timeout=10
            )
            self.assertEqual(connection.get_protocol_version_name(), "TLSv1.3")
            connection.close()
            raw.close()
        finally:
            gateway.close()

    def test_audio_body_cap_matches_asr_shim(self) -> None:
        """CSO A7 F4: the relay must reject at the shim's exact byte cap."""
        import ast

        tree = ast.parse((ROOT / "asr_shim.py").read_text(), filename="asr_shim.py")
        assignments = [
            node.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "MAX_REQUEST_BYTES"
                for target in node.targets
            )
        ]
        self.assertEqual(len(assignments), 1, "MAX_REQUEST_BYTES must be assigned once")

        def static_int(expression: ast.expr) -> int:
            if isinstance(expression, ast.Constant) and type(expression.value) is int:
                return expression.value
            if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Mult):
                return static_int(expression.left) * static_int(expression.right)
            self.fail("MAX_REQUEST_BYTES must remain a static integer expression")

        self.assertEqual(MAX_AUDIO_BODY_BYTES, static_int(assignments[0]))

    def test_audio_v2_caps_match_asr_shim_and_wire(self) -> None:
        import ast
        import ratls_gateway as gw
        import speech_v2_wire

        def read_static_const(filename: str, const_name: str) -> int:
            tree = ast.parse((ROOT / filename).read_text(), filename=filename)
            found = [
                node.value
                for node in tree.body
                if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == const_name for t in node.targets)
            ]
            self.assertEqual(len(found), 1, f"{filename}:{const_name} must be assigned once")

            def eval_int(expr: ast.expr) -> int:
                if isinstance(expr, ast.Constant) and type(expr.value) is int:
                    return expr.value
                if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mult):
                    return eval_int(expr.left) * eval_int(expr.right)
                self.fail(f"{filename}:{const_name} must be a static integer expression")

            return eval_int(found[0])

        self.assertEqual(gw.MAX_AUDIO_V2_BODY_BYTES, read_static_const("asr_shim.py", "MAX_V2_REQUEST_BYTES"))
        self.assertEqual(gw.MAX_AUDIO_V2_BODY_BYTES, read_static_const("speech_v2_wire.py", "MAX_V2_REQUEST_BYTES"))
        self.assertEqual(gw.MAX_AUDIO_V2_FALLBACK_MS, read_static_const("speech_v2_wire.py", "MAX_V2_WINDOW_MS"))
        self.assertEqual(speech_v2_wire.MAX_V2_WINDOW_MS, 15000)

    def test_der_round_trip_and_strict_trailing_reject(self) -> None:
        evidence = CompositeEvidence(*[bytes([index]) for index in range(1, 13)])
        self.assertEqual(CompositeEvidence.from_der(evidence.to_der()), evidence)
        with self.assertRaisesRegex(ValueError, "trailing"):
            CompositeEvidence.from_der(evidence.to_der() + b"x")

    def test_collector_stderr_cannot_escape_failure(self) -> None:
        collector = CommandCollector(
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('nonce=device-secret-evidence'); sys.exit(7)",
            ],
            timeout=5,
        )
        with self.assertRaises(CollectorError) as caught:
            collector.call({"operation": "test"})
        self.assertEqual(
            str(caught.exception), "attestation collector failed with exit 7"
        )
        self.assertNotIn("secret", str(caught.exception))

    def test_two_phase_gate_and_proxy(self) -> None:
        upstream = Upstream()
        upstream.start()
        gateway = GatewayProcess(upstream.port)
        try:
            nonce = bytes(range(OWNER_NONCE_BYTES))
            raw = socket.create_connection(("127.0.0.1", gateway.port), timeout=5)
            raw.sendall(PREFACE_MAGIC + nonce)
            context = SSL.Context(SSL.TLS_CLIENT_METHOD)
            context.set_min_proto_version(SSL.TLS1_3_VERSION)
            context.set_max_proto_version(SSL.TLS1_3_VERSION)
            context.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
            connection = SSL.Connection(context, raw)
            connection.setblocking(1)
            connection.set_connect_state()
            connection.set_tlsext_host_name(b"spp-engine")
            connection.do_handshake()

            peer = connection.get_peer_certificate().to_cryptography()
            extension = peer.extensions.get_extension_for_oid(
                x509.ObjectIdentifier(COMPOSITE_EVIDENCE_OID)
            )
            self.assertTrue(extension.critical)
            evidence = CompositeEvidence.from_der(extension.value.value)
            self.assertEqual(evidence.owner_nonce, nonce)
            self.assertEqual(
                evidence.tls_spki_der,
                peer.public_key().public_bytes(
                    encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER,
                    format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo,
                ),
            )

            import hashlib

            exporter_context = hashlib.sha256(
                EXPORTER_CONTEXT_DOMAIN
                + nonce
                + hashlib.sha256(evidence.tls_spki_der).digest()
            ).digest()
            client_exporter = connection.export_keying_material(
                EXPORTER_LABEL, EXPORTER_BYTES, exporter_context
            )
            connection.sendall(
                f"GET {EXPORTER_PROOF_PATH} HTTP/1.1\r\nHost: spp-engine\r\nContent-Length: 0\r\n\r\n".encode()
            )
            proof_head, proof_body = recv_http(connection)
            self.assertIn(b"200 OK", proof_head)
            proof = ExporterProof.from_der(proof_body)
            self.assertEqual(proof.owner_nonce, nonce)
            self.assertEqual(proof.tls_exporter, client_exporter)

            connection.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + b"Content-Length: 0\r\n"
                + b"Connection: close\r\n\r\n"
            )
            response_head, response_body = recv_http(connection)
            self.assertIn(b"200 OK", response_head)
            self.assertEqual(response_body, b'{"status":"ok"}')
            connection.close()
            raw.close()
            upstream.thread.join(timeout=5)
            self.assertTrue(upstream.request.startswith(b"POST /v1/chat/completions HTTP/1.1"))
        finally:
            gateway.close()

    def test_inference_before_exporter_proof_is_rejected(self) -> None:
        upstream = Upstream()
        upstream.start()
        gateway = GatewayProcess(upstream.port)
        try:
            raw = socket.create_connection(("127.0.0.1", gateway.port), timeout=5)
            raw.sendall(PREFACE_MAGIC + b"n" * OWNER_NONCE_BYTES)
            context = SSL.Context(SSL.TLS_CLIENT_METHOD)
            context.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
            connection = SSL.Connection(context, raw)
            connection.setblocking(1)
            connection.set_connect_state()
            connection.do_handshake()
            connection.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\nContent-Length: 0\r\n\r\n")
            with self.assertRaises((SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)):
                if connection.recv(1) == b"":
                    raise ConnectionError("closed")
            self.assertEqual(upstream.request, b"")
            connection.close()
            raw.close()
        finally:
            gateway.close()
            upstream.listener.close()


class CollectorVendorImportTest(unittest.TestCase):
    def test_vendor_import_beats_sibling_verifier_module(self) -> None:
        """The vendor `verifier` tree has no __init__.py; the repo's own
        verifier.py next to ratls_collector.py must not steal the import."""
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            vendor = Path(temp)
            (vendor / "verifier" / "nvml").mkdir(parents=True)
            (vendor / "verifier" / "cc_admin.py").write_text("MARK = 'vendor'\n")
            (vendor / "verifier" / "nvml" / "gpu_cert_chains.py").write_text(
                "class GpuCertificateChains:\n    pass\n"
            )
            environment_backup = os.environ.get("SPP_NVIDIA_VERIFIER_SRC")
            path_backup = list(sys.path)
            modules_backup = {
                name: module for name, module in sys.modules.items()
                if name == "verifier" or name.startswith("verifier.")
            }
            os.environ["SPP_NVIDIA_VERIFIER_SRC"] = str(vendor)
            try:
                import ratls_collector

                cc_admin, chains_class = ratls_collector._vendor_import()
                self.assertEqual(cc_admin.MARK, "vendor")
                self.assertEqual(chains_class.__name__, "GpuCertificateChains")
            finally:
                sys.path[:] = path_backup
                for name in [m for m in sys.modules
                             if m == "verifier" or m.startswith("verifier.")]:
                    del sys.modules[name]
                sys.modules.update(modules_backup)
                if environment_backup is None:
                    os.environ.pop("SPP_NVIDIA_VERIFIER_SRC", None)
                else:
                    os.environ["SPP_NVIDIA_VERIFIER_SRC"] = environment_backup


class CollectorAmdChainTest(unittest.TestCase):
    """The AMD leg without snpguest, on real Azure evidence: the report is the one
    the HCL report embeds, ARK/ASK are the pinned roots, only the VCEK is fetched."""

    FIXTURES = ROOT / "test" / "fixtures" / "spp-attest-azure"

    def setUp(self) -> None:
        import ratls_collector

        self.collector = ratls_collector
        self.amd = ratls_collector._amd_verifier()
        self.hcl = (self.FIXTURES / "hcl_report.bin").read_bytes()
        self.report = self.amd.parse_hcla(self.hcl).report
        self.vcek_pem = (self.FIXTURES / "vcek.pem").read_bytes()
        self.temp = tempfile.TemporaryDirectory()
        self.certs = Path(self.temp.name) / "certs"
        self.certs.mkdir()
        self.cache = Path(self.temp.name) / "cache"
        self.cache_backup = ratls_collector.VCEK_CACHE_DIR
        ratls_collector.VCEK_CACHE_DIR = str(self.cache)
        self.fetches: list[str] = []

    def tearDown(self) -> None:
        self.collector.VCEK_CACHE_DIR = self.cache_backup
        self.temp.cleanup()

    def _serve(self, pem: bytes):
        der = self.amd.x509.load_pem_x509_certificate(pem).public_bytes(
            self.amd.serialization.Encoding.DER
        )
        fetches = self.fetches

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        def urlopen(url, timeout=None):
            fetches.append(url)
            return Response(der)

        return mock.patch.object(self.collector.urllib.request, "urlopen", urlopen)

    def test_embedded_report_is_the_report_snpguest_wrote(self) -> None:
        self.assertEqual(self.report, (self.FIXTURES / "report.bin").read_bytes())

    def test_cached_vcek_needs_no_fetch(self) -> None:
        self.cache.mkdir()
        (self.cache / "vcek.pem").write_bytes(self.vcek_pem)
        with mock.patch.object(
            self.collector.urllib.request, "urlopen", side_effect=AssertionError("fetched")
        ):
            self.collector._amd_chain(self.certs, self.report)
        for name in ("ark.pem", "ask.pem"):
            self.assertEqual(
                (self.certs / name).read_bytes(), (ROOT / "roots/amd/Genoa" / name).read_bytes()
            )
        self.assertEqual((self.certs / "vcek.pem").read_bytes(), self.vcek_pem)

    def test_stale_cache_refetches_once_and_recaches(self) -> None:
        self.cache.mkdir()
        (self.cache / "vcek.pem").write_bytes((ROOT / "roots/amd/Milan/ask.pem").read_bytes())
        with self._serve(self.vcek_pem):
            self.collector._amd_chain(self.certs, self.report)
        self.assertEqual(len(self.fetches), 1)
        self.assertIn("kdsintf.amd.com/vcek/v1/Genoa/", self.fetches[0])
        self.assertEqual(
            self.amd.x509.load_pem_x509_certificate((self.cache / "vcek.pem").read_bytes()),
            self.amd.x509.load_pem_x509_certificate(self.vcek_pem),
        )

    def test_a_vcek_that_did_not_sign_the_report_is_refused(self) -> None:
        tampered = bytearray(self.report)
        tampered[0x50] ^= 1  # REPORT_DATA: the VCEK signature no longer covers it
        with self._serve(self.vcek_pem):
            with self.assertRaises(self.amd.VerificationError):
                self.collector._amd_chain(self.certs, bytes(tampered))
        self.assertFalse((self.cache / "vcek.pem").exists())


class RoutedRelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.default_upstream = RecordingUpstream(b'{"upstream":"sglang"}')
        self.audio_upstream = RecordingUpstream(b'{"upstream":"asr"}')
        self.gateway = GatewayProcess(
            self.default_upstream.port, audio_upstream_port=self.audio_upstream.port
        )

    def tearDown(self) -> None:
        self.gateway.close()
        self.default_upstream.close()
        self.audio_upstream.close()

    def test_per_request_path_routing_on_one_channel(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, bytes(range(32)))
        try:
            audio_body = b"FAKE-CANONICAL-WAV-BYTES"
            connection.sendall(
                b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + b"x-sol-device: client-spoof\r\n"
                + f"Content-Length: {len(audio_body)}\r\n\r\n".encode()
                + audio_body
            )
            head, body = recv_http(connection)
            self.assertIn(b"200 OK", head)
            self.assertEqual(body, b'{"upstream":"asr"}')

            chat_body = b'{"messages":[]}'
            connection.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + f"Content-Length: {len(chat_body)}\r\n\r\n".encode()
                + chat_body
            )
            head, body = recv_http(connection)
            self.assertEqual(body, b'{"upstream":"sglang"}')
        finally:
            connection.close()
            raw.close()

        self.assertEqual(len(self.audio_upstream.requests), 1)
        audio_head, recorded_audio_body = self.audio_upstream.requests[0]
        self.assertTrue(audio_head.startswith(b"POST /v1/audio/transcriptions HTTP/1.1"))
        self.assertEqual(len(self.default_upstream.requests), 1)
        chat_head, recorded_chat_body = self.default_upstream.requests[0]
        self.assertTrue(
            chat_head.startswith(b"POST /v1/chat/completions HTTP/1.1")
        )

        audio_device_match = re.search(rb"^x-sol-device:\s*([^\r\n]+)", audio_head, re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(audio_device_match)
        audio_device = audio_device_match.group(1).decode("ascii")

        chat_device_match = re.search(rb"^x-sol-device:\s*([^\r\n]+)", chat_head, re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(chat_device_match)
        chat_device = chat_device_match.group(1).decode("ascii")

        self.assertEqual(audio_device, chat_device)
        self.assertTrue(bool(DEVICE_LABEL_RE.match(audio_device)))
        self.assertNotEqual(audio_device, "client-spoof")
        self.assertNotEqual(audio_device, TEST_ENTITLEMENT)
        sha256_device = hashlib.sha256(TEST_ENTITLEMENT.encode()).hexdigest()
        self.assertNotEqual(audio_device, sha256_device)

        self.assertNotIn(b"client-spoof", audio_head)
        self.assertNotIn(b"authorization:", audio_head.lower())
        self.assertEqual(recorded_audio_body, audio_body)
        self.assertEqual(len(self.gateway.authority.requests), 1)
        self.assertEqual(
            self.gateway.authority.requests[0].get("X-Sol-Entitlement"),
            TEST_ENTITLEMENT,
        )
        self.assertEqual(
            self.gateway.authority.requests[0].get("User-Agent"),
            "spp-engine-authorizer/1",
        )
        _assert_no_authorization_header(self, self.gateway.authority.requests[0])

    def test_invalid_entitlement_is_rejected_before_any_upstream_byte(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"i" * 32)
        try:
            connection.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                b"Authorization: Bearer not-entitled\r\nContent-Length: 0\r\n\r\n"
            )
            head, body = recv_http(connection)
            self.assertIn(b"401 Unauthorized", head)
            self.assertEqual(body, b'{"error":"invalid entitlement credential"}')
        finally:
            connection.close()
            raw.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])
        self.assertEqual(len(self.gateway.authority.requests), 1)

    def test_missing_entitlement_is_rejected_without_portal_call(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"j" * 32)
        try:
            connection.sendall(
                b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n\r\n"
            )
            head, _body = recv_http(connection)
            self.assertIn(b"401 Unauthorized", head)
        finally:
            connection.close()
            raw.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])
        self.assertEqual(self.gateway.authority.requests, [])

    def test_duplicate_authorization_is_rejected_without_portal_call(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"k" * 32)
        try:
            connection.sendall(
                b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + AUTHORIZATION_LINE
                + b"\r\n"
            )
            head, _body = recv_http(connection)
            self.assertIn(b"401 Unauthorized", head)
        finally:
            connection.close()
            raw.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])
        self.assertEqual(self.gateway.authority.requests, [])

    def test_credential_change_on_channel_is_rejected_without_second_portal_call(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"l" * 32)
        try:
            connection.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + b"Content-Length: 0\r\n\r\n"
            )
            head, _body = recv_http(connection)
            self.assertIn(b"200 OK", head)

            connection.sendall(
                b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n"
                b"Authorization: Bearer changed-token\r\n\r\n"
            )
            head, _body = recv_http(connection)
            self.assertIn(b"401 Unauthorized", head)
        finally:
            connection.close()
            raw.close()
        self.assertEqual(len(self.default_upstream.requests), 1)
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(len(self.gateway.authority.requests), 1)

    def test_authorizer_outage_returns_503_before_any_upstream_byte(self) -> None:
        authority = EntitlementAuthority(response_status=500)
        gateway = GatewayProcess(
            self.default_upstream.port,
            audio_upstream_port=self.audio_upstream.port,
            authority=authority,
        )
        try:
            connection, raw = admitted_connection(gateway.port, b"u" * 32)
            try:
                connection.sendall(
                    b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + b"\r\n"
                )
                head, body = recv_http(connection)
                self.assertIn(b"503 Service Unavailable", head)
                self.assertEqual(body, b'{"error":"entitlement service unavailable"}')
            finally:
                connection.close()
                raw.close()
        finally:
            gateway.close()
            authority.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])

    def test_chunked_response_streams_through(self) -> None:
        chunked_upstream = RecordingUpstream(b'{"streamed":true}', chunked=True)
        gateway = GatewayProcess(
            chunked_upstream.port, audio_upstream_port=self.audio_upstream.port
        )
        try:
            connection, raw = admitted_connection(gateway.port, b"c" * 32)
            try:
                connection.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + b"Content-Length: 0\r\n\r\n"
                )
                data = bytearray()
                while b"0\r\n\r\n" not in data:
                    data.extend(connection.recv(4096))
                self.assertIn(b"Transfer-Encoding: chunked", data)
                self.assertIn(b'{"st', data)
                self.assertIn(b'reamed":true}', data)

                # the channel remains usable after a chunked exchange
                connection.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + b"Content-Length: 0\r\n\r\n"
                )
                data = bytearray()
                while b"0\r\n\r\n" not in data:
                    data.extend(connection.recv(4096))
            finally:
                connection.close()
                raw.close()
        finally:
            gateway.close()
            chunked_upstream.close()

    def test_unallowlisted_paths_rejected_404_no_upstream_bytes(self) -> None:
        denied_requests = [
            b"GET /health HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"\r\n",
            b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"\r\n",
            b"GET /get_server_info HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"\r\n",
            b"GET /metrics HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"\r\n",
            b"POST /v1/responses HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"Content-Length: 0\r\n\r\n",
            b"GET /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"\r\n",
            b"POST /v1/chat/completions?x=1 HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"Content-Length: 0\r\n\r\n",
            b"POST /v1/audio/speech HTTP/1.1\r\nHost: spp-engine\r\n" + AUTHORIZATION_LINE + b"Content-Length: 0\r\n\r\n",
        ]
        connection, raw = admitted_connection(self.gateway.port, b"z" * 32)
        try:
            for req in denied_requests:
                connection.sendall(req)
                head, body = recv_http(connection)
                self.assertIn(b"404 Not Found", head)
                self.assertEqual(body, b'{"error":"not found"}')
        finally:
            connection.close()
            raw.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])


    def test_premature_inference_rejected_zero_bytes_both_upstreams(self) -> None:
        raw = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=5)
        raw.sendall(PREFACE_MAGIC + b"n" * OWNER_NONCE_BYTES)
        context = SSL.Context(SSL.TLS_CLIENT_METHOD)
        context.set_verify(SSL.VERIFY_NONE, lambda *_args: True)
        connection = SSL.Connection(context, raw)
        connection.setblocking(1)
        connection.set_connect_state()
        connection.do_handshake()
        connection.sendall(
            b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        with self.assertRaises((SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)):
            if connection.recv(1) == b"":
                raise ConnectionError("closed")
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])
        connection.close()
        raw.close()

    def test_oversized_audio_request_gets_413_and_channel_survives(self) -> None:
        """CSO A7 F1: relay-level 413, no upstream contact, channel keeps working."""
        connection, raw = admitted_connection(self.gateway.port, b"e" * 32)
        try:
            body = b"x" * (11 * 1024 * 1024 + 1)
            connection.sendall(
                b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
            )
            connection.sendall(body)  # client streams on, oblivious to the 413
            head, _ = recv_http(connection)
            self.assertIn(b"413", head.split(b"\r\n")[0])
            self.assertNotIn(b"connection: close", head.lower())

            follow_up = b"NEXT-REQUEST"
            connection.sendall(
                b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + f"Content-Length: {len(follow_up)}\r\n\r\n".encode()
                + follow_up
            )
            head, response_body = recv_http(connection)
            self.assertIn(b"200 OK", head)
            self.assertEqual(response_body, b'{"upstream":"asr"}')
        finally:
            connection.close()
            raw.close()
        # only the follow-up reached the sidecar; the oversized request never did
        self.assertEqual(len(self.audio_upstream.requests), 1)
        self.assertEqual(self.audio_upstream.requests[0][1], follow_up)
        self.assertEqual(self.default_upstream.requests, [])

    def test_absurd_audio_length_gets_413_then_clean_close(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"f" * 32)
        try:
            connection.sendall(
                b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + b"Content-Length: 68719476736\r\n\r\n"  # 64 GiB: beyond the drain ceiling
            )
            head, _ = recv_http(connection)
            self.assertIn(b"413", head.split(b"\r\n")[0])
            self.assertIn(b"connection: close", head.lower())
            with self.assertRaises((SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)):
                if connection.recv(1) == b"":
                    raise ConnectionError("closed")
        finally:
            connection.close()
            raw.close()
        self.assertEqual(self.audio_upstream.requests, [])
        self.assertEqual(self.default_upstream.requests, [])

    def test_oversized_chat_request_is_not_capped(self) -> None:
        """The cap is audio-route-only: chat bodies (base64 frames) may be larger."""
        connection, raw = admitted_connection(self.gateway.port, b"g" * 32)
        try:
            body = b"y" * (11 * 1024 * 1024 + 64)
            connection.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
            )
            connection.sendall(body)
            head, response_body = recv_http(connection)
            self.assertIn(b"200 OK", head)
            self.assertEqual(response_body, b'{"upstream":"sglang"}')
        finally:
            connection.close()
            raw.close()
        self.assertEqual(len(self.default_upstream.requests), 1)
        self.assertEqual(self.default_upstream.requests[0][1], body)
        self.assertEqual(self.audio_upstream.requests, [])

    def test_chunked_request_body_fails_closed(self) -> None:
        connection, raw = admitted_connection(self.gateway.port, b"d" * 32)
        try:
            connection.sendall(
                b"POST /v1/audio/transcriptions HTTP/1.1\r\nHost: spp-engine\r\n"
                + AUTHORIZATION_LINE
                + b"Transfer-Encoding: chunked\r\n\r\n"
            )
            with self.assertRaises((SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)):
                if connection.recv(1) == b"":
                    raise ConnectionError("closed")
            self.assertEqual(self.audio_upstream.requests, [])
            self.assertEqual(self.default_upstream.requests, [])
        finally:
            connection.close()
            raw.close()

    def test_two_channels_with_the_same_credential_each_authorize_once(self) -> None:
        conn1, raw1 = admitted_connection(self.gateway.port, b"1" * 32)
        try:
            conn1.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2\r\n"
                + AUTHORIZATION_LINE
                + b"\r\n{}"
            )
            head1, body1 = recv_http(conn1)
            self.assertIn(b"200 OK", head1)
            self.assertEqual(body1, b'{"upstream":"sglang"}')
        finally:
            conn1.close()
            raw1.close()

        conn2, raw2 = admitted_connection(self.gateway.port, b"2" * 32)
        try:
            conn2.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2\r\n"
                + AUTHORIZATION_LINE
                + b"\r\n{}"
            )
            head2, body2 = recv_http(conn2)
            self.assertIn(b"200 OK", head2)
            self.assertEqual(body2, b'{"upstream":"sglang"}')
        finally:
            conn2.close()
            raw2.close()

        self.assertEqual(len(self.gateway.authority.requests), 2)
        for req in self.gateway.authority.requests:
            self.assertEqual(req.get("X-Sol-Entitlement"), TEST_ENTITLEMENT)
            _assert_no_authorization_header(self, req)


class ChannelLifetimeTest(unittest.TestCase):
    """A revoked entitlement must stop being served on an already-admitted
    channel: T_max refuses new requests, and the hard deadline at T_max + G
    closes a request trickled under the idle timeout."""

    def setUp(self) -> None:
        self.upstream = RecordingUpstream(b'{"upstream":"sglang"}')

    def tearDown(self) -> None:
        self.upstream.close()

    def test_channel_past_t_max_refuses_a_new_admission(self) -> None:
        gateway = GatewayProcess(
            self.upstream.port,
            channel_lifetime=0.2,
            channel_force_close_grace=30,
            socket_timeout=30,
        )
        try:
            connection, raw = admitted_connection(gateway.port, b"m" * 32)
            try:
                body = b'{"messages":[]}'
                connection.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                head, resp_body = recv_http(connection)
                self.assertIn(b"200 OK", head)
                self.assertEqual(resp_body, b'{"upstream":"sglang"}')

                time.sleep(0.4)  # elapse past T_max, well short of the grace

                connection.sendall(
                    b"GET /v1/models HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + b"\r\n"
                )
                with self.assertRaises(
                    (SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)
                ):
                    if connection.recv(1) == b"":
                        raise ConnectionError("closed")
            finally:
                connection.close()
                raw.close()
        finally:
            gateway.close()
        # the second request never reached the loopback upstream
        self.assertEqual(len(self.upstream.requests), 1)

    def test_channel_force_closed_mid_request_at_t_max_plus_grace(self) -> None:
        gateway = GatewayProcess(
            self.upstream.port,
            channel_lifetime=0.2,
            channel_force_close_grace=0.2,
            socket_timeout=30,  # idle-read timeout must not be what fires here
        )
        try:
            connection, raw = admitted_connection(gateway.port, b"n" * 32)
            try:
                body = b"x" * 4096
                connection.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body[:16]  # trickle: declare 4096, send 16, then stall
                )
                started = time.monotonic()
                with self.assertRaises(
                    (SSL.SysCallError, SSL.ZeroReturnError, ConnectionError)
                ):
                    if connection.recv(1) == b"":
                        raise ConnectionError("closed")
                elapsed = time.monotonic() - started
                # force-closed near T_max+G (0.4s) -- not left open until the
                # 30s idle timeout, which proves the hard deadline fired
                # rather than the per-read idle check.
                self.assertLess(elapsed, 5)
            finally:
                connection.close()
                raw.close()
        finally:
            gateway.close()

    def test_stalled_handshake_force_closed_at_t_max_plus_grace(self) -> None:
        gateway = GatewayProcess(
            self.upstream.port,
            channel_lifetime=0.2,
            channel_force_close_grace=0.2,
            socket_timeout=30,
        )
        try:
            raw = socket.create_connection(("127.0.0.1", gateway.port), timeout=10)
            try:
                raw.sendall(PREFACE_MAGIC + b"s" * OWNER_NONCE_BYTES)
                started = time.monotonic()
                # never start the TLS handshake; the gateway must still let go
                while raw.recv(4096):
                    pass
                self.assertLess(time.monotonic() - started, 5)
            finally:
                raw.close()
        finally:
            gateway.close()
        self.assertEqual(self.upstream.requests, [])

    def test_stalled_handshake_closed_at_admission_timeout(self) -> None:
        gateway = GatewayProcess(
            self.upstream.port,
            channel_lifetime=30,
            channel_force_close_grace=30,
            socket_timeout=30,
            admission_timeout=0.3,
        )
        try:
            raw = socket.create_connection(("127.0.0.1", gateway.port), timeout=10)
            try:
                raw.sendall(PREFACE_MAGIC + b"t" * OWNER_NONCE_BYTES)
                started = time.monotonic()
                while raw.recv(4096):
                    pass
                self.assertLess(time.monotonic() - started, 5)
            finally:
                raw.close()
        finally:
            gateway.close()

    def test_admitted_channel_outlives_admission_timeout(self) -> None:
        gateway = GatewayProcess(
            self.upstream.port,
            channel_lifetime=30,
            channel_force_close_grace=30,
            socket_timeout=30,
            admission_timeout=0.5,
        )
        try:
            connection, raw = admitted_connection(gateway.port, b"u" * 32)
            try:
                time.sleep(1.0)  # well past the admission timeout
                body = b'{"messages":[]}'
                connection.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: spp-engine\r\n"
                    + AUTHORIZATION_LINE
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                head, response_body = recv_http(connection)
                self.assertIn(b"200 OK", head)
                self.assertEqual(response_body, b'{"upstream":"sglang"}')
            finally:
                connection.close()
                raw.close()
        finally:
            gateway.close()


class RetiredPortalCredentialScanTest(unittest.TestCase):
    def test_retired_portal_credentials_absent_from_tree(self) -> None:
        fixture_path = ROOT / "test" / "fixtures" / "shape-c-retired-portal-credential.txt"
        self.assertTrue(fixture_path.is_file(), "retired portal credential fixture must exist")
        fixture_text = fixture_path.read_text(encoding="utf-8")
        needles = [line.strip() for line in fixture_text.splitlines() if line.strip()]
        self.assertEqual(len(needles), 3, "fixture must contain exactly 3 needles")

        positive_result = subprocess.run(
            ["grep", "-nI", "-F", "-f", str(fixture_path), str(fixture_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        positive_hits = [
            line.strip()
            for line in positive_result.stdout.splitlines()
            if line.strip()
        ]
        self.assertEqual(len(positive_hits), len(needles))

        # Tracked files only: that is what the appliance bakes (its build refuses a dirty
        # tree). A recursive grep also read .git/COMMIT_EDITMSG, .venv and stray files.
        negative_result = subprocess.run(
            ["git", "grep", "-nI", "-F", "-f", str(fixture_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        hits = [
            line.strip()
            for line in negative_result.stdout.splitlines()
            if line.strip()
        ]
        fixture_relative = "test/fixtures/shape-c-retired-portal-credential.txt"
        unexpected_hits = [
            hit
            for hit in hits
            if not hit.startswith(f"./{fixture_relative}:")
            and not hit.startswith(f"{fixture_relative}:")
        ]
        self.assertEqual(
            unexpected_hits,
            [],
            f"Found retired portal credential references in worktree: {unexpected_hits}",
        )


if __name__ == "__main__":
    unittest.main()
