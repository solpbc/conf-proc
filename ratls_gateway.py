#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Fail-closed SPP engine RA-TLS gateway.

The client sends a bounded nonce preface, verifies the per-session certificate
evidence during the TLS 1.3 handshake, then verifies an exporter-bound AK quote
at the reserved proof endpoint.  Only after both phases does this process admit
the connection.  It never logs inference request/response bodies; forwarded
bytes are unchanged, reading only a model-reported usage object on a finished
chat response.

Post-admission, the relay parses HTTP/1.1 FRAMING (request line, header lines,
body lengths) and reads only a model-reported usage object on a finished chat
response.  Before the first upstream byte, it validates the request's bearer
credential against the portal's live entitlement state; each later request on
the channel must carry the same credential.  It derives the process-randomized
metering label from the portal-authorized journal binding (not stable across restart of this process)
rather than trusting a client-asserted ``x-sol-device`` value.  Bodies stream
through untouched and unlogged.  With ``--audio-upstream-port``,
``/v1/audio/*`` routes to the ASR sidecar loopback and everything else routes
to SGLang.  One exception answers instead of tearing down: an audio-route body
declared over the sidecar's request cap gets a relay-level 413 without the
upstream ever being opened, and the attested channel survives.  The Phase-1/2
admission contract is unchanged — this is post-admission behavior, invisible to
``ratls-contract.json``.

Every connection also carries an absolute lifetime from accept, independent
of read activity: ``--channel-lifetime-seconds`` (T_max) is checked in the
relay loop, so a channel still open past it is refused a new request; and
``--channel-force-close-grace-seconds`` (G) backstops that with a hard socket
deadline at T_max + G that force-closes the connection at any stage, even
mid-request.  Before admission, ``--admission-timeout-seconds`` bounds the
preface, handshake and exporter proof far tighter.

The external collector command reads one JSON object on stdin and writes one
JSON object on stdout.  It owns hardware-specific evidence collection; this
gateway owns the TLS key, framing, binding values, admission gate, and proxy.
Run with ``--print-collector-contract`` for the exact operation schemas.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import select
import shlex
import signal
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from OpenSSL import SSL, crypto

from ratls_status_proofs import Collateral, ProofCache, StatusUnavailable, StatusWorker

from ratls_contract import (
    STATUS_PROOFS,
    CERTIFICATE_BINDING_DOMAIN,
    COMPOSITE_EVIDENCE_OID,
    EXPORTER_BINDING_DOMAIN,
    EXPORTER_BYTES,
    EXPORTER_CONTEXT_DOMAIN,
    EXPORTER_LABEL,
    EXPORTER_PROOF_MEDIA_TYPE,
    EXPORTER_PROOF_PATH,
    OWNER_NONCE_BYTES,
    PREFACE_MAGIC,
    CompositeEvidence,
    ExporterProof,
)
from allowance import Allowance, Authorization, OccupancyExceeded, audio_units, parse_authorization
from usage_tally import (
    ChatTally,
    LoopbackMetricsServer,
    UsageWalker,
)


LOG = logging.getLogger("spp-ratls-gateway")
MAX_PROOF_REQUEST_BYTES = 16 * 1024
MAX_COLLECTOR_OUTPUT_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 180
AUDIO_PATH_PREFIX = b"/v1/audio/"
MAX_RELAY_HEAD_BYTES = 32 * 1024
RELAY_CHUNK_BYTES = 65536
# Mirrors asr_shim.MAX_REQUEST_BYTES. The relay answers an oversized audio
# request 413 itself, before opening the upstream: the shim 413s-and-closes
# without reading the body, so relaying one would fail the mid-body send and
# tear down the whole attested channel (CSO A7 F1). Audio route only — chat
# bodies (base64 frames) legitimately exceed this.
MAX_AUDIO_BODY_BYTES = 11 * 1024 * 1024
# Mirrors asr_shim.MAX_V2_REQUEST_BYTES and speech_v2_wire.MAX_V2_WINDOW_MS.
MAX_AUDIO_V2_BODY_BYTES = 2 * 1024 * 1024
MAX_AUDIO_V2_FALLBACK_MS = 15000
# Keep-alive drain ceiling: a mildly oversized body is drained so the channel
# survives its own 413; a declared length beyond this closes the channel.
MAX_AUDIO_DRAIN_BYTES = 64 * 1024 * 1024
# Ceilings, not preferences: a revoked entitlement stops being served within
# T_max + G + one portal read (<=41 min at these defaults).
# Shape C / G3: there is no engine bearer. _http_relay bounds revocation by
# this T_max + G turnover, not by a portal credential held by the engine.
DEFAULT_CHANNEL_LIFETIME_SECONDS = 1800.0
DEFAULT_CHANNEL_FORCE_CLOSE_GRACE_SECONDS = 600.0
# Accept-to-admission ceiling. Covers collector queueing too (TPM access is
# serialized); a measured worst minute of live load needed well under this.
DEFAULT_ADMISSION_TIMEOUT_SECONDS = 60.0
_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


class CollectorError(RuntimeError):
    """Hardware collector failure whose external diagnostics must not escape."""


class RelayProtocolError(ValueError):
    """HTTP framing the fail-closed relay refuses to carry."""


class UpstreamUnavailableError(RuntimeError):
    """Post-admission upstream connect or mid-response failure."""


class EntitlementRejectedError(RuntimeError):
    """The presented portal credential is absent, invalid, or inactive."""


class EntitlementUnavailableError(RuntimeError):
    """The portal could not make an authoritative entitlement decision.

    `detail` is one of a fixed, content-free set of tokens splitting what used to
    be a single `authorizer_unavailable` log reason into which leg of the
    gateway -> portal call failed: `status` (the portal answered with an
    unexpected HTTP status), `timeout` (the call exceeded
    --entitlement-timeout), `dns` (name resolution failed), `tls` (the TLS
    handshake to the portal failed), or `connect` (any other network-level
    failure -- refused, reset, unreachable). Added 2026-08-30 (`cto-41`) after
    three engine-health pages (08-07, 08-24, 08-30) where one code covered five
    different failure shapes and cost real diagnosis time each time.
    """

    def __init__(self, message: str, detail: str) -> None:
        super().__init__(message)
        self.detail = detail


def _classify_portal_network_error(exc: BaseException) -> str:
    """Map a urlopen-raised network failure to a fixed, content-free token.

    `urllib.request` wraps every connection-level OSError (DNS, connect, TLS,
    timeout) in a `URLError`, with the original exception on `.reason` -- so the
    real type has to be read off that attribute, not off `exc` itself, or every
    case here would fall through to the generic bucket.
    """
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, TimeoutError):
        return "timeout"
    if isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, ssl.SSLError):
        return "tls"
    return "connect"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never forward an entitlement credential across an HTTP redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


class PortalEntitlementAuthorizer:
    """Validate one journal credential against the portal's live entitlement state.

    Shape C / G3: the engine carries no portal credential. The owner's
    X-Sol-Entitlement is the only authorizing factor. Revocation is bounded
    by channel turnover (T_max + G), not by an engine bearer.
    """

    def __init__(self, url: str, timeout: int) -> None:
        parsed = urllib.parse.urlsplit(url)
        loopback_http = parsed.scheme == "http" and parsed.hostname in {
            "127.0.0.1",
            "::1",
            "localhost",
        }
        if parsed.scheme != "https" and not loopback_http:
            raise ValueError("entitlement URL must use HTTPS (HTTP is loopback-only)")
        if parsed.username or parsed.password or parsed.fragment:
            raise ValueError("entitlement URL must not contain credentials or a fragment")
        if timeout <= 0:
            raise ValueError("entitlement timeout must be positive")
        self.url = url
        self.timeout = timeout
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def authorize(self, credential: str) -> Authorization:
        request = urllib.request.Request(
            self.url,
            data=b"",
            method="POST",
            headers={
                "X-Sol-Entitlement": credential,
                "Cache-Control": "no-store",
                "User-Agent": "spp-engine-authorizer/1",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                if response.status != 204:
                    raise EntitlementUnavailableError(
                        "portal returned an invalid authorization response", detail="status"
                    )
                try:
                    return parse_authorization(response.headers)
                except (ValueError, TypeError, RecursionError):
                    raise EntitlementUnavailableError("invalid authorization metadata", detail="status") from None
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in {401, 403}:
                    raise EntitlementRejectedError("portal rejected entitlement") from None
                raise EntitlementUnavailableError(
                    "portal authorization failed", detail="status"
                ) from None
            finally:
                exc.close()
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            raise EntitlementUnavailableError(
                "portal authorization unavailable", detail=_classify_portal_network_error(exc)
            ) from None


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(payload: dict[str, Any], key: str) -> bytes:
    value = payload.get(key)
    if not isinstance(value, str):
        raise ValueError(f"collector response field {key!r} must be base64 text")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"collector response field {key!r} is invalid base64") from exc


def certificate_binding(owner_nonce: bytes, spki_der: bytes, gpu_envelope: bytes) -> bytes:
    return hashlib.sha256(
        CERTIFICATE_BINDING_DOMAIN
        + owner_nonce
        + hashlib.sha256(spki_der).digest()
        + hashlib.sha256(gpu_envelope).digest()
    ).digest()


def exporter_context(owner_nonce: bytes, spki_der: bytes) -> bytes:
    return hashlib.sha256(
        EXPORTER_CONTEXT_DOMAIN + owner_nonce + hashlib.sha256(spki_der).digest()
    ).digest()


def exporter_binding(
    owner_nonce: bytes, spki_der: bytes, tls_exporter: bytes, gpu_envelope: bytes
) -> bytes:
    return hashlib.sha256(
        EXPORTER_BINDING_DOMAIN
        + owner_nonce
        + hashlib.sha256(spki_der).digest()
        + tls_exporter
        + hashlib.sha256(gpu_envelope).digest()
    ).digest()


class CommandCollector:
    def __init__(self, command: list[str], timeout: int) -> None:
        if not command:
            raise ValueError("collector command is required")
        self.command = command
        self.timeout = timeout
        # The TPM report path opens raw /dev/tpm0 (single opener); concurrent
        # admissions racing the collector fail EBUSY. Evidence collection is
        # rare and sub-second — serialize it.
        self._lock = threading.Lock()
        self._diagnostic_lock = threading.Lock()
        self._state = "idle"
        self._operation = "none"
        self._started = 0.0
        self._last_result = "none"
        self._queue_timeouts = 0
        self._execution_timeouts = 0
        self._unavailable = False

    def snapshot(self) -> dict[str, object]:
        """Construct a content-free view without waiting for collection."""
        with self._diagnostic_lock:
            return {
                "state": self._state,
                "operation": self._operation,
                "active_seconds": max(0.0, time.monotonic() - self._started)
                if self._state == "running" else 0.0,
                "last_result": self._last_result,
                "queue_timeouts": self._queue_timeouts,
                "execution_timeouts": self._execution_timeouts,
                "available": not self._unavailable,
            }

    @staticmethod
    def _group_active(pgid: int) -> bool:
        # Linux zombies cannot run or hold the TPM. Orphan zombies may await
        # PID 1 reaping, so killpg(0) alone cannot establish quiescence.
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                try:
                    with open(f"/proc/{entry.name}/stat", "rb") as stream:
                        fields = stream.read().rsplit(b")", 1)[1].split()
                    if int(fields[2]) == pgid and fields[0] not in {b"Z", b"X"}:
                        return True
                except (FileNotFoundError, ProcessLookupError):
                    continue
        return False

    def _cleanup(self, process: subprocess.Popen) -> bool:
        end = time.monotonic() + 1.0
        try:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=max(0.001, end - time.monotonic()))
            while self._group_active(process.pid):
                if time.monotonic() >= end:
                    return False
                time.sleep(0.01)
            return True
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            return False
        finally:
            # Do not communicate() again: a descendant can retain a pipe.
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        # Linux closes the descriptor even when close reports
                        # an error; process quiescence was checked separately.
                        pass

    def call(
        self, request: dict[str, object], *, deadline: float | None = None
    ) -> dict[str, Any]:
        end = min(deadline if deadline is not None else float("inf"),
                  time.monotonic() + self.timeout)
        remaining = end - time.monotonic()
        if remaining <= 0 or not self._lock.acquire(timeout=remaining):
            with self._diagnostic_lock:
                self._queue_timeouts += 1
            raise CollectorError("attestation collector queue timeout")
        process = None
        result = "failed"
        try:
            if self._unavailable:
                result = "cleanup_failed"
                raise CollectorError("attestation collector unavailable")
            if time.monotonic() >= end:
                result = "queue_timeout"
                with self._diagnostic_lock:
                    self._queue_timeouts += 1
                raise CollectorError("attestation collector queue timeout")
            operation = request.get("operation")
            if operation not in {"certificate-evidence-v1", "exporter-proof-v1", "status-inventory-v1"}:
                operation = "unknown"
            payload = (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode()
            with self._diagnostic_lock:
                self._state = "running"
                self._operation = operation
                self._started = time.monotonic()
            if time.monotonic() >= end:
                result = "queue_timeout"
                with self._diagnostic_lock:
                    self._queue_timeouts += 1
                raise CollectorError("attestation collector queue timeout")
            process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout, _ = process.communicate(payload, timeout=max(0.001, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                result = "execution_timeout"
                with self._diagnostic_lock:
                    self._execution_timeouts += 1
                raise CollectorError("attestation collector execution timeout") from None
            if process.returncode != 0:
                raise CollectorError(f"attestation collector failed with exit {process.returncode}")
            if len(stdout) > MAX_COLLECTOR_OUTPUT_BYTES:
                raise CollectorError("attestation collector output exceeds limit")
            try:
                response = json.loads(stdout)
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise CollectorError("attestation collector returned invalid JSON") from None
            if not isinstance(response, dict):
                raise CollectorError("attestation collector response must be an object")
            result = "success"
            return response
        finally:
            clean = process is None or self._cleanup(process)
            with self._diagnostic_lock:
                if not clean:
                    self._unavailable = True
                    result = "cleanup_failed"
                self._state = "unavailable" if self._unavailable else "idle"
                self._operation = "none"
                self._last_result = result
            self._lock.release()
            if not clean:
                raise CollectorError("attestation collector cleanup failed") from None

    def collect_status_inventory(self) -> dict[str, str]:
        return self.call({"operation": "status-inventory-v1"})

    def collect_composite(self, owner_nonce: bytes, spki_der: bytes, *, deadline: float | None = None) -> CompositeEvidence:
        response = self.call(
            {
                "operation": "certificate-evidence-v1",
                "owner_nonce_b64": _b64(owner_nonce),
                "tls_spki_der_b64": _b64(spki_der),
                "binding_domain": CERTIFICATE_BINDING_DOMAIN.decode("ascii"),
                "binding_formula": "SHA256(domain || nonce || SHA256(tls_spki_der) || SHA256(SPPGPU1_TLV))",
            }, deadline=deadline,
        )
        evidence = CompositeEvidence(
            owner_nonce=_unb64(response, "owner_nonce_b64"),
            tls_spki_der=_unb64(response, "tls_spki_der_b64"),
            amd_report=_unb64(response, "amd_report_b64"),
            hcl_report=_unb64(response, "hcl_report_b64"),
            ak_public_key_pem=_unb64(response, "ak_public_key_pem_b64"),
            quote_message=_unb64(response, "quote_message_b64"),
            quote_signature=_unb64(response, "quote_signature_b64"),
            quote_pcrs=_unb64(response, "quote_pcrs_b64"),
            amd_ark_pem=_unb64(response, "amd_ark_pem_b64"),
            amd_ask_pem=_unb64(response, "amd_ask_pem_b64"),
            amd_vcek_pem=_unb64(response, "amd_vcek_pem_b64"),
            gpu_envelope=_unb64(response, "gpu_envelope_b64"),
        )
        if evidence.owner_nonce != owner_nonce:
            raise CollectorError("collector echoed a different owner nonce")
        if evidence.tls_spki_der != spki_der:
            raise CollectorError("collector echoed a different TLS SPKI")
        expected = certificate_binding(owner_nonce, spki_der, evidence.gpu_envelope)
        if response.get("qualifying_data_hex") != expected.hex():
            raise CollectorError("collector certificate quote used the wrong qualifying data")
        return evidence

    def collect_exporter_proof(
        self,
        owner_nonce: bytes,
        spki_der: bytes,
        tls_exporter: bytes,
        gpu_envelope: bytes,
        *, deadline: float | None = None,
    ) -> ExporterProof:
        qualifying_data = exporter_binding(
            owner_nonce, spki_der, tls_exporter, gpu_envelope
        )
        response = self.call(
            {
                "operation": "exporter-proof-v1",
                "owner_nonce_b64": _b64(owner_nonce),
                "tls_spki_der_b64": _b64(spki_der),
                "tls_exporter_b64": _b64(tls_exporter),
                "gpu_envelope_sha256": hashlib.sha256(gpu_envelope).hexdigest(),
                "qualifying_data_hex": qualifying_data.hex(),
                "binding_domain": EXPORTER_BINDING_DOMAIN.decode("ascii"),
                "binding_formula": "SHA256(domain || nonce || SHA256(tls_spki_der) || tls_exporter || SHA256(SPPGPU1_TLV))",
            }, deadline=deadline,
        )
        if response.get("qualifying_data_hex") != qualifying_data.hex():
            raise CollectorError("collector exporter quote used the wrong qualifying data")
        return ExporterProof(
            owner_nonce=owner_nonce,
            tls_spki_der=spki_der,
            tls_exporter=tls_exporter,
            quote_message=_unb64(response, "quote_message_b64"),
            quote_signature=_unb64(response, "quote_signature_b64"),
            quote_pcrs=_unb64(response, "quote_pcrs_b64"),
        )


def _make_certificate(
    key: ec.EllipticCurvePrivateKey, extension_der: bytes, status_der: bytes | None = None
) -> x509.Certificate:
    now = datetime.now(timezone.utc)  # datetime.UTC needs 3.11; CVM is 3.10
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spp-engine")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=10))
        .add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier(COMPOSITE_EVIDENCE_OID), extension_der
            ),
            critical=True,
        )
    )
    if status_der is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(STATUS_PROOFS["oid"]), status_der),
            critical=False,
        )
    certificate = builder.sign(key, hashes.SHA256())
    if len(certificate.public_bytes(serialization.Encoding.DER)) > STATUS_PROOFS["limits"]["max_certificate_bytes"]:
        raise StatusUnavailable("attestation certificate exceeds limit")
    return certificate


def _tls_context(
    key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate
) -> SSL.Context:
    context = SSL.Context(SSL.TLS_SERVER_METHOD)
    context.set_min_proto_version(SSL.TLS1_3_VERSION)
    context.set_max_proto_version(SSL.TLS1_3_VERSION)
    context.set_options(SSL.OP_NO_TICKET)
    context.use_privatekey(crypto.PKey.from_cryptography_key(key))
    context.use_certificate(crypto.X509.from_cryptography(certificate))
    context.check_privatekey()
    return context


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("peer closed during RA-TLS preface")
        chunks.extend(chunk)
    return bytes(chunks)


def _recv_proof_request(connection: SSL.Connection) -> None:
    data = bytearray()
    marker = b"\r\n\r\n"
    while marker not in data:
        if len(data) >= MAX_PROOF_REQUEST_BYTES:
            raise ValueError("exporter-proof request headers exceed limit")
        chunk = connection.recv(min(4096, MAX_PROOF_REQUEST_BYTES - len(data)))
        if not chunk:
            raise ConnectionError("peer closed before exporter-proof request")
        data.extend(chunk)
    head, remainder = bytes(data).split(marker, 1)
    if remainder:
        raise ValueError("application bytes arrived before exporter proof completed")
    lines = head.split(b"\r\n")
    if not lines or lines[0] != f"GET {EXPORTER_PROOF_PATH} HTTP/1.1".encode("ascii"):
        raise ValueError("first TLS request must be the exporter-proof endpoint")
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if not separator:
            raise ValueError("malformed exporter-proof request header")
        if name.strip().lower() == b"content-length" and value.strip() != b"0":
            raise ValueError("exporter-proof request must not carry a body")


def _send_proof(connection: SSL.Connection, proof_der: bytes) -> None:
    response = (
        b"HTTP/1.1 200 OK\r\n"
        + f"Content-Type: {EXPORTER_PROOF_MEDIA_TYPE}\r\n".encode("ascii")
        + f"Content-Length: {len(proof_der)}\r\n".encode("ascii")
        + b"Cache-Control: no-store\r\nConnection: keep-alive\r\n\r\n"
        + proof_der
    )
    connection.sendall(response)


class _RelayReader:
    """Bounded buffered reader over an SSL connection or plain socket."""

    def __init__(self, connection: Any, idle_timeout: float | None = None) -> None:
        self._connection = connection
        self._buffer = bytearray()
        self._idle_timeout = idle_timeout

    def _recv(self) -> bytes:
        # The admitted SSL connection is blocking with no socket timeout, so
        # idle enforcement needs an explicit readiness wait — but only when
        # OpenSSL holds no already-decrypted bytes.
        if (
            self._idle_timeout is not None
            and getattr(self._connection, "pending", lambda: 1)() == 0
        ):
            readable, _, _ = select.select([self._connection], [], [], self._idle_timeout)
            if not readable:
                raise TimeoutError("idle attested channel timed out")
        try:
            return self._connection.recv(RELAY_CHUNK_BYTES)
        except (SSL.ZeroReturnError, SSL.SysCallError):
            return b""

    def read_head(self) -> bytes | None:
        """Read through CRLFCRLF inclusive; None on clean EOF at a boundary."""
        marker = b"\r\n\r\n"
        while marker not in self._buffer:
            if len(self._buffer) >= MAX_RELAY_HEAD_BYTES:
                raise RelayProtocolError("head exceeds limit")
            chunk = self._recv()
            if not chunk:
                if not self._buffer:
                    return None
                raise RelayProtocolError("peer closed mid-head")
            self._buffer.extend(chunk)
        index = self._buffer.index(marker) + len(marker)
        head = bytes(self._buffer[:index])
        del self._buffer[:index]
        return head

    def read_line(self, limit: int = 1024) -> bytes:
        while b"\r\n" not in self._buffer:
            if len(self._buffer) >= limit:
                raise RelayProtocolError("line exceeds limit")
            chunk = self._recv()
            if not chunk:
                raise RelayProtocolError("peer closed mid-line")
            self._buffer.extend(chunk)
        index = self._buffer.index(b"\r\n") + 2
        line = bytes(self._buffer[:index])
        del self._buffer[:index]
        return line

    def read_available(self, limit: int) -> bytes:
        if not self._buffer:
            chunk = self._recv()
            if not chunk:
                return b""
            self._buffer.extend(chunk)
        take = min(limit, len(self._buffer))
        data = bytes(self._buffer[:take])
        del self._buffer[:take]
        return data


def _parse_relay_headers(lines: list[bytes]) -> dict[bytes, list[bytes]]:
    headers: dict[bytes, list[bytes]] = {}
    for line in lines:
        if not line:
            continue
        name, separator, value = line.partition(b":")
        if not separator or not _HEADER_NAME_RE.fullmatch(name):
            raise RelayProtocolError("malformed header line")
        headers.setdefault(name.lower(), []).append(value.strip())
    return headers


def _single_content_length(headers: dict[bytes, list[bytes]]) -> int | None:
    lengths = headers.get(b"content-length", [])
    if not lengths:
        return None
    if len(lengths) > 1 or not lengths[0].isdigit():
        raise RelayProtocolError("invalid content-length")
    return int(lengths[0])


def _request_body_length(headers: dict[bytes, list[bytes]]) -> int:
    if b"expect" in headers or b"upgrade" in headers:
        raise RelayProtocolError("unsupported request header")
    if b"transfer-encoding" in headers:
        raise RelayProtocolError("chunked request bodies are not carried")
    return _single_content_length(headers) or 0


def _bearer_credential(headers: dict[bytes, list[bytes]]) -> str:
    values = headers.get(b"authorization", [])
    if len(values) != 1:
        raise EntitlementRejectedError("exactly one authorization header is required")
    scheme, separator, credential = values[0].partition(b" ")
    if (
        not separator
        or scheme.lower() != b"bearer"
        or not re.fullmatch(rb"[\x21-\x7e]+", credential)
    ):
        raise EntitlementRejectedError("a bearer credential is required")
    if len(credential) > 4096:
        raise EntitlementRejectedError("bearer credential exceeds limit")
    try:
        return credential.decode("ascii")
    except UnicodeDecodeError as exc:
        raise EntitlementRejectedError("bearer credential must be ASCII") from exc


def _canonical_request_head(lines: list[bytes], device_id: str) -> bytes:
    retained = [
        line
        for line in lines[1:]
        if line.partition(b":")[0].strip().lower()
        not in {b"authorization", b"x-sol-device", b"x-sol-spp-journal", b"x-sol-spp-allowance"}
    ]
    return b"\r\n".join(
        [lines[0], *retained, f"x-sol-device: {device_id}".encode("ascii"), b"", b""]
    )


def _response_body_mode(
    status: int, method: bytes, headers: dict[bytes, list[bytes]]
) -> tuple[str, int]:
    if method == b"HEAD" or status in (204, 304):
        return "none", 0
    encodings = headers.get(b"transfer-encoding", [])
    if encodings:
        joined = b",".join(encodings).lower().replace(b" ", b"")
        if joined != b"chunked":
            raise RelayProtocolError("unsupported transfer-encoding")
        return "chunked", 0
    length = _single_content_length(headers)
    if length is not None:
        return "length", length
    return "close", 0


def _send_relay_413(client: Any, close: bool) -> None:
    body = b'{"error":"request exceeds maximum size"}'
    client.sendall(
        b"HTTP/1.1 413 Request Entity Too Large\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + (b"Connection: close\r\n" if close else b"")
        + b"\r\n"
        + body
    )


def _send_relay_404(client: Any, close: bool) -> None:
    body = b'{"error":"not found"}'
    client.sendall(
        b"HTTP/1.1 404 Not Found\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + (b"Connection: close\r\n" if close else b"")
        + b"\r\n"
        + body
    )


def _send_entitlement_error(client: Any, status: int) -> None:
    if status == 401:
        reason = b"Unauthorized"
        body = b'{"error":"invalid entitlement credential"}'
        authenticate = b'WWW-Authenticate: Bearer realm="spp"\r\n'
    else:
        reason = b"Service Unavailable"
        body = b'{"error":"entitlement service unavailable"}'
        authenticate = b""
    client.sendall(
        f"HTTP/1.1 {status} {reason.decode('ascii')}\r\n".encode("ascii")
        + b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + authenticate
        + b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
        + body
    )


def _drain_exact(reader: _RelayReader, length: int) -> bool:
    """Discard exactly ``length`` body bytes; False if the peer closed first."""
    remaining = length
    while remaining:
        chunk = reader.read_available(min(RELAY_CHUNK_BYTES, remaining))
        if not chunk:
            return False
        remaining -= len(chunk)
    return True


def _copy_exact(
    reader: _RelayReader,
    destination: Any,
    length: int,
    observer: Callable[[bytes], None] | None = None,
) -> None:
    remaining = length
    while remaining:
        chunk = reader.read_available(min(RELAY_CHUNK_BYTES, remaining))
        if not chunk:
            raise RelayProtocolError("peer closed mid-body")
        destination.sendall(chunk)
        if observer is not None:
            observer(chunk)
        remaining -= len(chunk)


def _copy_chunked(
    reader: _RelayReader,
    destination: Any,
    observer: Callable[[bytes], None] | None = None,
) -> None:
    while True:
        size_line = reader.read_line()
        destination.sendall(size_line)
        try:
            chunk_size = int(size_line.strip().split(b";", 1)[0], 16)
        except ValueError as exc:
            raise RelayProtocolError("invalid chunk size") from exc
        if chunk_size:
            _copy_exact(reader, destination, chunk_size, observer=observer)
            _copy_exact(reader, destination, 2)  # CRLF
            continue
        while True:  # trailer section through the final blank line
            line = reader.read_line()
            destination.sendall(line)
            if line == b"\r\n":
                return


def _wait_allowance(client, delay: float) -> None:
    if delay <= 0:
        return
    deadline = time.monotonic() + delay
    poller = select.poll()
    terminal = select.POLLHUP | select.POLLERR | select.POLLNVAL | getattr(select, "POLLRDHUP", 0)
    poller.register(client.fileno(), terminal)
    while True:
        left = deadline - time.monotonic()
        events = poller.poll(max(0, int(left * 1000) + 1))
        if any(flags & terminal for _, flags in events):
            raise ConnectionError("client closed during allowance cooldown")
        if time.monotonic() >= deadline:
            return


def _send_occupancy_error(client) -> None:
    body = b'{"error":"simultaneous processing limit"}'
    client.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n"
                   b"Retry-After: 1\r\nConnection: close\r\n" +
                   f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)


def _audio_duration(headers: dict[bytes, list[bytes]], max_ms: int = 330_000) -> int:
    values = headers.get(b"x-sol-audio-milliseconds", [])
    if len(values) == 1 and re.fullmatch(rb"[0-9]{1,6}", values[0]):
        value = int(values[0])
        if value <= max_ms:
            return value
    return max_ms


def _http_relay(
    client: SSL.Connection,
    default_upstream: tuple[str, int],
    audio_upstream: tuple[str, int] | None,
    timeout: int,
    authorizer: PortalEntitlementAuthorizer,
    channel_lifetime: float,
    channel_started: float,
    tally: ChatTally,
    allowance: Allowance,
    enable_audio_v2: bool = False,
) -> None:
    """Serial per-request HTTP/1.1 relay over the one admitted channel.

    Routes each request by path to the audio or default loopback upstream on a
    fresh per-request connection (loopback connects are ~free; no stale
    keep-alive replay hazard).  Forwards heads verbatim and streams bodies by
    framing only — bodies are never interpreted or logged.

    ``channel_lifetime`` (T_max) is checked at the top of every iteration, so
    no path (the 413-drain ``continue`` included) can skip it, and again once
    a new head arrives.  A request already in flight is the caller's hard
    deadline at T_max + G to stop.
    """
    reader = _RelayReader(client, idle_timeout=timeout)
    admitted_credential: str | None = None
    device_id: str | None = None
    authorization: Authorization | None = None

    def lifetime_expired() -> bool:
        if time.monotonic() - channel_started < channel_lifetime:
            return False
        LOG.info("event=channel_lifetime_expired")
        return True

    while True:
        if lifetime_expired():
            return
        head = reader.read_head()
        if head is None:
            return
        # A head wait that began before T_max can complete after it.
        if lifetime_expired():
            return
        lines = head[:-4].split(b"\r\n")
        request_parts = lines[0].split(b" ")
        if (
            len(request_parts) != 3
            or request_parts[2] != b"HTTP/1.1"
            or not request_parts[1].startswith(b"/")
        ):
            raise RelayProtocolError("malformed request line")
        method, path = request_parts[0], request_parts[1]
        headers = _parse_relay_headers(lines[1:])
        try:
            credential = _bearer_credential(headers)
            if admitted_credential is None:
                authorization = authorizer.authorize(credential)
                admitted_credential = credential
                device_id = tally.label_for(authorization.journal)
                LOG.info("event=entitlement_admitted")
            elif not hmac.compare_digest(credential, admitted_credential):
                raise EntitlementRejectedError(
                    "credential changed within an admitted channel"
                )
        except EntitlementRejectedError:
            LOG.warning("event=entitlement_rejected reason=invalid_or_inactive")
            _send_entitlement_error(client, 401)
            return
        except EntitlementUnavailableError as exc:
            LOG.warning(
                "event=entitlement_rejected reason=authorizer_unavailable detail=%s",
                exc.detail,
            )
            _send_entitlement_error(client, 503)
            return
        assert device_id is not None
        head = _canonical_request_head(lines, device_id)
        body_length = _request_body_length(headers)
        client_wants_close = b"close" in [
            value.lower() for value in headers.get(b"connection", [])
        ]
        if (method, path) == (b"POST", b"/v1/chat/completions"):
            target = default_upstream
            is_audio = False
            is_audio_v2 = False
            audio_body_cap = MAX_AUDIO_BODY_BYTES
        elif (method, path) == (b"POST", b"/v1/audio/transcriptions") and audio_upstream is not None:
            target = audio_upstream
            is_audio = True
            is_audio_v2 = False
            audio_body_cap = MAX_AUDIO_BODY_BYTES
        elif (
            enable_audio_v2
            and (method, path) == (b"POST", b"/v2/audio/transcriptions")
            and audio_upstream is not None
        ):
            target = audio_upstream
            is_audio = True
            is_audio_v2 = True
            audio_body_cap = MAX_AUDIO_V2_BODY_BYTES
        else:
            if client_wants_close or body_length > MAX_AUDIO_DRAIN_BYTES:
                _send_relay_404(client, close=True)
                return
            _send_relay_404(client, close=False)
            if not _drain_exact(reader, body_length):
                return
            continue
        if is_audio and body_length > audio_body_cap:
            # Relay-level reject-before-read: the upstream is never opened,
            # and the body is never forwarded.
            if client_wants_close or body_length > MAX_AUDIO_DRAIN_BYTES:
                _send_relay_413(client, close=True)
                return
            _send_relay_413(client, close=False)
            if not _drain_exact(reader, body_length):
                return
            continue
        assert authorization is not None
        try:
            lease = allowance.begin(authorization)
        except OccupancyExceeded:
            _send_occupancy_error(client)
            return
        audio_max_ms = MAX_AUDIO_V2_FALLBACK_MS if is_audio_v2 else 330_000
        work_started, completed, status, duration_ms, walker = False, False, 0, audio_max_ms, None
        try:
            if lease is not None:
                _wait_allowance(client, lease.delay)
            try:
                upstream = socket.create_connection(target, timeout=timeout)
            except OSError as exc:
                raise UpstreamUnavailableError("upstream connect failed") from exc
            try:
                upstream.sendall(head)
                if body_length:
                    _copy_exact(reader, upstream, body_length)
                work_started = True
                upstream_reader = _RelayReader(upstream)
                while True:
                    response_head = upstream_reader.read_head()
                    if response_head is None:
                        raise UpstreamUnavailableError("upstream closed before response")
                    response_lines = response_head[:-4].split(b"\r\n")
                    status_parts = response_lines[0].split(b" ", 2)
                    if (
                        len(status_parts) < 2
                        or not status_parts[0].startswith(b"HTTP/1.1")
                        or len(status_parts[1]) != 3
                        or not status_parts[1].isdigit()
                    ):
                        raise RelayProtocolError("malformed status line")
                    status = int(status_parts[1])
                    # The duration is trusted only from the local shim and never
                    # becomes an owner-visible header, even with allowance OFF.
                    response_head = b"\r\n".join([response_lines[0], *[
                        line for line in response_lines[1:]
                        if line.partition(b":")[0].strip().lower() != b"x-sol-audio-milliseconds"
                    ], b"", b""])
                    client.sendall(response_head)
                    if 100 <= status < 200:
                        continue  # interim response; the real one follows
                    response_headers = _parse_relay_headers(response_lines[1:])
                    duration_ms = _audio_duration(response_headers, max_ms=audio_max_ms)
                    mode, length = _response_body_mode(status, method, response_headers)
                    if not is_audio:
                        walker = UsageWalker()
                        try:
                            if mode == "length":
                                if length:
                                    _copy_exact(
                                        upstream_reader, client, length, observer=walker.feed
                                    )
                                tally.commit_response(device_id, walker, truncated=False)
                            elif mode == "chunked":
                                _copy_chunked(
                                    upstream_reader, client, observer=walker.feed
                                )
                                tally.commit_response(device_id, walker, truncated=False)
                            elif mode == "close":
                                while True:
                                    chunk = upstream_reader.read_available(RELAY_CHUNK_BYTES)
                                    if not chunk:
                                        break
                                    client.sendall(chunk)
                                    walker.feed(chunk)
                                tally.commit_response(device_id, walker, truncated=False)
                                completed = True
                                return  # close-delimited response ends the channel
                        except (RelayProtocolError, OSError, ConnectionError):
                            tally.commit_response(device_id, walker, truncated=True)
                            raise
                    else:
                        if mode == "length" and length:
                            _copy_exact(upstream_reader, client, length)
                        elif mode == "chunked":
                            _copy_chunked(upstream_reader, client)
                        elif mode == "close":
                            while True:
                                chunk = upstream_reader.read_available(RELAY_CHUNK_BYTES)
                                if not chunk:
                                    break
                                client.sendall(chunk)
                            completed = True
                            return  # close-delimited response ends the channel
                    completed = True
                    break
            finally:
                upstream.close()
        finally:
            units = 0
            if lease is not None and work_started and not (400 <= status < 500 or status == 503):
                if is_audio:
                    units = audio_units(duration_ms, lease.policy)
                elif completed and walker is not None and not walker.disabled and not walker.bad and walker.last is not None:
                    units = sum(walker.last)
                else:
                    units = 262_144
            allowance.finish(lease, units, work_started)
        if client_wants_close:
            return


class _ConnectionDeadline:
    """Force-closes a connection at a re-armable deadline, whatever it is
    blocked on. shutdown() (not close()) is what reliably wakes a recv blocked
    on another thread. The lock keeps a superseded timer from firing after a
    re-arm, so admission can never race the admission deadline."""

    def __init__(self, raw: socket.socket) -> None:
        self._raw = raw
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None

    def arm(self, seconds: float, event: str) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(max(seconds, 0.0), self._fire, args=(event,))
            self._timer.daemon = True
            self._timer.start()

    def cancel(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    def _fire(self, event: str) -> None:
        with self._lock:
            if threading.current_thread() is not self._timer:
                return
            LOG.warning("event=%s", event)
            try:
                self._raw.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class GatewayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        collector: CommandCollector,
        authorizer: PortalEntitlementAuthorizer,
        upstream: tuple[str, int],
        socket_timeout: int,
        audio_upstream: tuple[str, int] | None = None,
        channel_lifetime: float = DEFAULT_CHANNEL_LIFETIME_SECONDS,
        channel_force_close_grace: float = DEFAULT_CHANNEL_FORCE_CLOSE_GRACE_SECONDS,
        admission_timeout: float = DEFAULT_ADMISSION_TIMEOUT_SECONDS,
        tally: ChatTally | None = None,
        status_cache: ProofCache | None = None,
        enable_audio_v2: bool = False,
    ) -> None:
        self.status_cache = status_cache
        self.collector = collector
        self.authorizer = authorizer
        self.upstream = upstream
        self.socket_timeout = socket_timeout
        self.audio_upstream = audio_upstream
        self.enable_audio_v2 = enable_audio_v2
        self.channel_lifetime = channel_lifetime
        self.channel_force_close_grace = channel_force_close_grace
        self.admission_timeout = admission_timeout
        self.tally = tally if tally is not None else ChatTally()
        self.allowance = Allowance()
        super().__init__(address, GatewayHandler)

    def service_actions(self) -> None:
        self.allowance.expire()


class GatewayHandler(socketserver.BaseRequestHandler):
    server: GatewayServer

    def handle(self) -> None:
        raw: socket.socket = self.request
        raw.settimeout(self.server.socket_timeout)
        connection: SSL.Connection | None = None
        # Armed at accept, not admission: setblocking(1) below drops the socket
        # timeout, so a stalled handshake or proof request is otherwise unbounded.
        channel_started = time.monotonic()
        hard_deadline = self.server.channel_lifetime + self.server.channel_force_close_grace
        deadline = _ConnectionDeadline(raw)
        admission_deadline = channel_started + min(self.server.admission_timeout, hard_deadline)
        deadline.arm(
            admission_deadline - time.monotonic(),
            "admission_deadline_expired",
        )
        try:
            preface = _recv_exact(raw, len(PREFACE_MAGIC) + OWNER_NONCE_BYTES)
            if preface[: len(PREFACE_MAGIC)] != PREFACE_MAGIC:
                raise ValueError("invalid RA-TLS preface magic")
            owner_nonce = preface[len(PREFACE_MAGIC) :]

            if self.server.status_cache is not None:
                self.server.status_cache.snapshot()
            key = ec.generate_private_key(ec.SECP256R1())
            spki_der = key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            evidence = self.server.collector.collect_composite(owner_nonce, spki_der, deadline=admission_deadline)
            status_der = (self.server.status_cache.snapshot(evidence.gpu_envelope)
                          if self.server.status_cache is not None else None)
            certificate = _make_certificate(key, evidence.to_der(), status_der)
            connection = SSL.Connection(_tls_context(key, certificate), raw)
            connection.setblocking(1)
            connection.set_accept_state()
            connection.do_handshake()

            context = exporter_context(owner_nonce, spki_der)
            tls_exporter = connection.export_keying_material(
                EXPORTER_LABEL, EXPORTER_BYTES, context
            )
            _recv_proof_request(connection)
            proof = self.server.collector.collect_exporter_proof(
                owner_nonce, spki_der, tls_exporter, evidence.gpu_envelope, deadline=admission_deadline
            )
            if self.server.status_cache is not None:
                self.server.status_cache.snapshot(evidence.gpu_envelope)
            _send_proof(connection, proof.to_der())
            if self.server.status_cache is not None:
                self.server.status_cache.snapshot(evidence.gpu_envelope)

            deadline.arm(
                channel_started + hard_deadline - time.monotonic(),
                "channel_force_closed",
            )
            LOG.info("event=attested_channel_admitted")
            _http_relay(
                connection,
                self.server.upstream,
                self.server.audio_upstream,
                self.server.socket_timeout,
                self.server.authorizer,
                self.server.channel_lifetime,
                channel_started,
                self.server.tally,
                self.server.allowance,
                self.server.enable_audio_v2,
            )
        except Exception as exc:
            if isinstance(exc, StatusUnavailable):
                reason = "status_proofs_not_ready"
            elif isinstance(exc, CollectorError):
                reason = "collector_failed"
            elif isinstance(exc, TimeoutError):
                reason = "timeout"
            elif isinstance(exc, ConnectionError):
                reason = "peer_closed"
            elif isinstance(exc, RelayProtocolError):
                reason = "relay_protocol_rejected"
            elif isinstance(exc, UpstreamUnavailableError):
                reason = "upstream_unavailable"
            elif isinstance(exc, (ValueError, SSL.Error)):
                reason = "protocol_or_tls_rejected"
            else:
                reason = "internal_error"
            # Never log exception text here: collector/vendor diagnostics can
            # carry nonce, device, or evidence metadata. The rejection class
            # is the complete persistent-log surface.
            LOG.warning("event=attested_channel_rejected reason=%s", reason)
        finally:
            deadline.cancel()
            if connection is not None:
                try:
                    connection.shutdown()
                except Exception:
                    pass
                try:
                    connection.close()
                except Exception:
                    pass


COLLECTOR_CONTRACT = {
    "stdin": "one JSON object",
    "stdout": "one JSON object; no diagnostic text",
    "stderr": "diagnostics only; never evidence or content",
    "certificate-evidence-v1 response base64 fields": [
        "owner_nonce_b64",
        "tls_spki_der_b64",
        "amd_report_b64",
        "hcl_report_b64",
        "ak_public_key_pem_b64",
        "quote_message_b64",
        "quote_signature_b64",
        "quote_pcrs_b64",
        "amd_ark_pem_b64",
        "amd_ask_pem_b64",
        "amd_vcek_pem_b64",
        "gpu_envelope_b64",
    ],
    "certificate-evidence-v1 response hex fields": ["qualifying_data_hex"],
    "exporter-proof-v1 response base64 fields": [
        "quote_message_b64",
        "quote_signature_b64",
        "quote_pcrs_b64",
    ],
    "exporter-proof-v1 response hex fields": ["qualifying_data_hex"],
    "status-inventory-v1 request": {"operation": "status-inventory-v1"},
    "status-inventory-v1 response fields": ["chain_b64", "driver", "vbios", "architecture"],
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=9443)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, default=8000)
    parser.add_argument("--audio-upstream-host", default="127.0.0.1")
    parser.add_argument(
        "--audio-upstream-port", type=int, default=None,
        help="route /v1/audio/* to this loopback upstream (enables the "
        "per-request HTTP relay; omit for the single-upstream opaque tunnel)",
    )
    parser.add_argument(
        "--enable-audio-v2",
        action="store_true",
        help="opt-in: route POST /v2/audio/transcriptions to the audio upstream",
    )
    parser.add_argument("--metrics-host", default="127.0.0.1")
    parser.add_argument("--metrics-port", type=int, default=9100)
    parser.add_argument("--collector-command")
    parser.add_argument("--collector-timeout", type=int, default=120)
    parser.add_argument("--socket-timeout", type=int, default=180)
    parser.add_argument(
        "--entitlement-url",
        help="portal endpoint that authorizes the first post-attestation bearer credential",
    )
    parser.add_argument("--entitlement-timeout", type=int, default=5)
    parser.add_argument(
        "--channel-lifetime-seconds",
        type=float,
        default=DEFAULT_CHANNEL_LIFETIME_SECONDS,
        help="absolute lifetime (T_max) of an admitted channel; a channel "
        "still open past this is refused a new request at the top of the "
        "relay loop",
    )
    parser.add_argument(
        "--channel-force-close-grace-seconds",
        type=float,
        default=DEFAULT_CHANNEL_FORCE_CLOSE_GRACE_SECONDS,
        help="grace (G) beyond --channel-lifetime-seconds before a hard "
        "socket deadline force-closes the channel even mid-request",
    )
    parser.add_argument(
        "--admission-timeout-seconds",
        type=float,
        default=DEFAULT_ADMISSION_TIMEOUT_SECONDS,
        help="a connection not admitted (preface, handshake, exporter proof) "
        "within this many seconds of accept is force-closed",
    )
    parser.add_argument("--status-proofs", action="store_true",
                        help="deliver independently refreshed signed status proofs")
    parser.add_argument("--print-collector-contract", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.print_collector_contract:
        print(json.dumps(COLLECTOR_CONTRACT, indent=2, sort_keys=True))
        return 0
    if not args.collector_command:
        raise SystemExit("--collector-command is required")
    if not args.entitlement_url:
        raise SystemExit("--entitlement-url is required")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    collector = CommandCollector(shlex.split(args.collector_command), args.collector_timeout)
    authorizer = PortalEntitlementAuthorizer(
        args.entitlement_url,
        args.entitlement_timeout,
    )
    audio_upstream = (
        (args.audio_upstream_host, args.audio_upstream_port)
        if args.audio_upstream_port
        else None
    )
    tally = ChatTally()
    from spp_health_push import SnapshotWriter
    health_writer = SnapshotWriter(collector, tally.fleet)
    health_writer.start()
    metrics_server = LoopbackMetricsServer((args.metrics_host, args.metrics_port), tally)
    metrics_thread = threading.Thread(target=metrics_server.serve_forever, daemon=True)
    metrics_thread.start()
    status_cache = ProofCache(Collateral()) if args.status_proofs else None
    status_worker = StatusWorker(collector, status_cache) if status_cache is not None else None
    if status_worker is not None:
        status_worker.start()
    try:
        with GatewayServer(
            (args.listen_host, args.listen_port),
            collector,
            authorizer,
            (args.upstream_host, args.upstream_port),
            args.socket_timeout,
            audio_upstream=audio_upstream,
            channel_lifetime=args.channel_lifetime_seconds,
            channel_force_close_grace=args.channel_force_close_grace_seconds,
            admission_timeout=args.admission_timeout_seconds,
            tally=tally,
            status_cache=status_cache,
            enable_audio_v2=args.enable_audio_v2,
        ) as server:
            host, port = server.server_address
            print(json.dumps({"event": "listening", "host": host, "port": port}), flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    finally:
        health_writer.stop()
        if status_worker is not None:
            status_worker.stop()
        metrics_server.shutdown()
        metrics_server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
