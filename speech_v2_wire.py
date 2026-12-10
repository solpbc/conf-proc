#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Versioned speech v2 wire parser and isolated SPCH v1 worker pool.

Pure Python 3.10+ stdlib plus ``strict_wav``. Contains zero audio-decoder,
ML-runtime, or web-framework imports. Loaded by ``asr_shim_v2.py`` only
when speech v2 profiles are explicitly configured.
"""

from __future__ import annotations

import array
import dataclasses
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from strict_wav import CANONICAL_SAMPLE_RATE, WavReject, build_canonical_wav, parse_canonical_wav

PROTOCOL_VERSION = 2
MAX_V2_REQUEST_BYTES = 2 * 1024 * 1024
MAX_V2_META_BYTES = 2048
MAX_V2_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_V2_FRAGMENTS = 4096
MAX_V2_WINDOW_MS = 30000
MAX_V2_WINDOW_SAMPLES = (CANONICAL_SAMPLE_RATE * MAX_V2_WINDOW_MS) // 1000
INDIC_MAX_V2_WINDOW_SAMPLES = (CANONICAL_SAMPLE_RATE * 15000) // 1000

SPCH_MAGIC = b"SPCH"
SPCH_VERSION = 1
SPCH_KIND_OPEN = 1
SPCH_KIND_READY = 2
SPCH_KIND_DECODE = 3
SPCH_KIND_DECODE_RESP = 4
SPCH_KIND_CLOSE = 5
SPCH_KIND_CLOSE_ACK = 6
SPCH_KIND_ERROR = 255
SPCH_MAX_HEADER_BYTES = 16 * 1024
SPCH_MAX_BODY_BYTES = 4 * 1024 * 1024
SPCH_MAX_REQUEST_BODY_BYTES = 20 * 1024 * 1024

@dataclasses.dataclass(frozen=True)
class AdapterRoleSpec:
    required_roles: frozenset[str]
    optional_roles: frozenset[str]
    max_window_samples: int

    @property
    def allowed_roles(self) -> frozenset[str]:
        return self.required_roles | self.optional_roles


HELPER_PROTOCOL = "speech-worker-v1"
ADAPTER_SPECS: dict[str, AdapterRoleSpec] = {
    "sherpa-nemo-ctc-v1": AdapterRoleSpec(
        required_roles=frozenset({"graph", "external_weights", "tokens"}),
        optional_roles=frozenset(),
        max_window_samples=INDIC_MAX_V2_WINDOW_SAMPLES,
    ),
    "sherpa-nemo-transducer-v1": AdapterRoleSpec(
        required_roles=frozenset({"encoder_graph", "decoder_graph", "joiner_graph", "tokens"}),
        optional_roles=frozenset({"external_weights"}),
        max_window_samples=MAX_V2_WINDOW_SAMPLES,
    ),
    "sherpa-zipformer-transducer-v1": AdapterRoleSpec(
        required_roles=frozenset({"encoder_graph", "decoder_graph", "joiner_graph", "tokens"}),
        optional_roles=frozenset({"external_weights"}),
        max_window_samples=MAX_V2_WINDOW_SAMPLES,
    ),
}
ALLOWED_ADAPTERS = frozenset(ADAPTER_SPECS.keys())
ALLOWED_PRECISIONS = frozenset({"word_interval", "token_interval", "token_onset", "window_only"})


def duration_ms_ceil(samples_len: int, sample_rate: int = CANONICAL_SAMPLE_RATE) -> int:
    if not is_strict_int(samples_len) or samples_len < 1:
        raise ValueError("samples_len must be a positive integer")
    if not is_strict_int(sample_rate) or sample_rate < 1:
        raise ValueError("sample_rate must be a positive integer")
    return (samples_len * 1000 + sample_rate - 1) // sample_rate


def adapter_role_spec(adapter: Any) -> AdapterRoleSpec:
    if not isinstance(adapter, str) or adapter not in ADAPTER_SPECS:
        raise ValueError("unsupported adapter")
    return ADAPTER_SPECS[adapter]


def validate_adapter_member_roles(adapter: str, roles: list[Any] | tuple[Any, ...]) -> None:
    if not isinstance(roles, (list, tuple)):
        raise ValueError("member roles must be an ordered sequence")
    spec = adapter_role_spec(adapter)
    min_count = len(spec.required_roles)
    max_count = len(spec.allowed_roles)
    if not (min_count <= len(roles) <= max_count):
        if min_count == max_count:
            raise ValueError(f"adapter {adapter} must declare exactly {min_count} members")
        raise ValueError(f"adapter {adapter} must declare {min_count} to {max_count} members")
    seen: set[str] = set()
    for role in roles:
        if not isinstance(role, str) or role not in spec.allowed_roles:
            raise ValueError(f"invalid member role for {adapter}")
        if role in seen:
            raise ValueError(f"duplicate member role {role}")
        seen.add(role)
    if not spec.required_roles.issubset(seen):
        raise ValueError(f"adapter {adapter} missing required member roles")

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

META_KEYS = frozenset(
    {
        "protocol_version",
        "request_id",
        "profile_id",
        "sample_rate",
        "samples_len",
        "expected_precision",
        "audio_sha256",
    }
)
SAMPLE_FORMAT_PCM16_WAV = "pcm16_wav"
SAMPLE_FORMAT_PCM_F32LE = "pcm_f32le"
ALLOWED_SAMPLE_FORMATS = frozenset({SAMPLE_FORMAT_PCM16_WAV, SAMPLE_FORMAT_PCM_F32LE})
META_OPTIONAL_KEYS = frozenset({"sample_format"})
META_ALLOWED_KEYS = META_KEYS | META_OPTIONAL_KEYS
FRAGMENT_REQUIRED_KEYS = frozenset({"join", "start_sample", "end_sample"})
FRAGMENT_KEYS = frozenset({"join", "start_sample", "end_sample", "confidence"})
CONFIG_KEYS = frozenset(
    {
        "worker_executable",
        "worker_sha256",
        "worker_size_bytes",
        "ort_library",
        "ort_sha256",
        "ort_size_bytes",
        "pool_size",
        "num_threads",
        "max_queue",
        "startup_timeout_s",
        "request_timeout_s",
        "shutdown_timeout_s",
        "profiles",
    }
)
PROFILE_KEYS = frozenset(
    {
        "enabled",
        "adapter",
        "precision",
        "generation_dir",
        "generation_id",
        "sample_rate",
        "max_window_samples",
        "expected_vocab_size",
        "expected_subsampling_factor",
        "members",
    }
)
MEMBER_KEYS = frozenset({"role", "filename", "size_bytes", "sha256"})
DECODE_RESP_HEADER_KEYS = frozenset(
    {"request_id", "profile_id", "audio_sha256", "samples_len", "elapsed_ms"}
)
DECODE_PAYLOAD_KEYS = frozenset({"precision", "text", "fragments"})


class V2RequestReject(ValueError):
    """Structured client-input rejection for POST /v2/audio/transcriptions."""

    def __init__(self, status: int, reason: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason
        self.message = message


class V2PoolError(RuntimeError):
    """Structured runtime pool failure mapped onto HTTP status + reason."""

    def __init__(
        self,
        status: int,
        reason: str,
        message: str,
        *,
        retry_after: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason
        self.message = message
        self.retry_after = retry_after


class SpchProtocolError(RuntimeError):
    """Fatal framing, correlation, or worker-contract violation."""


class SpchTimeoutError(RuntimeError):
    """Bounded startup, decode, or shutdown timeout on a worker subprocess."""


def is_strict_int(value: Any) -> bool:
    return type(value) is int


def is_safe_plain_name(name: Any) -> bool:
    if not isinstance(name, str) or not SAFE_NAME_RE.match(name):
        return False
    if ".." in name or name.startswith(".") or name.endswith("."):
        return False
    if "/" in name or "\\" in name or ":" in name or "\x00" in name:
        return False
    return True


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_nonfinite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def loads_strict_json(raw: bytes | str) -> Any:
    if isinstance(raw, bytes):
        text = raw.decode("utf-8")
    else:
        text = raw
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite_constant,
    )


def v2_error_payload(reason: str, message: str) -> dict[str, Any]:
    return {
        "protocol_version": PROTOCOL_VERSION,
        "reason": reason,
        "error": message,
    }


def _sha256_file_exact(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return total, digest.hexdigest()


def _assert_no_symlink_components(path: Path) -> None:
    if not path.is_absolute():
        raise ValueError("path must be absolute")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        st = os.lstat(current)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("symlink component prohibited")


def _paths_overlap(first: Path, second: Path) -> bool:
    a = first.resolve()
    b = second.resolve()
    if a == b:
        return True
    try:
        a.relative_to(b)
        return True
    except ValueError:
        pass
    try:
        b.relative_to(a)
        return True
    except ValueError:
        return False


@dataclasses.dataclass(frozen=True)
class ModelMemberSpec:
    role: str
    filename: str
    size_bytes: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class V2ProfileSpec:
    profile_id: str
    adapter: str
    precision: str
    generation_dir: str
    generation_id: str | None
    sample_rate: int
    max_window_samples: int
    expected_vocab_size: int | None
    expected_subsampling_factor: int | None
    members: tuple[ModelMemberSpec, ...]


@dataclasses.dataclass(frozen=True)
class V2ProfilesConfig:
    worker_executable: str
    worker_sha256: str
    worker_size_bytes: int
    ort_library: str
    ort_sha256: str
    ort_size_bytes: int
    pool_size: int
    num_threads: int
    max_queue: int
    startup_timeout_s: float
    request_timeout_s: float
    shutdown_timeout_s: float
    profiles: dict[str, V2ProfileSpec]


@dataclasses.dataclass(frozen=True)
class V2RequestMeta:
    protocol_version: int
    request_id: str
    profile_id: str
    sample_rate: int
    samples_len: int
    expected_precision: str
    audio_sha256: str
    sample_format: str = SAMPLE_FORMAT_PCM16_WAV
    sample_format_explicit: bool = False
    audio_prevalidated: bool = dataclasses.field(default=False, repr=False, compare=False)


def _parse_bounded_float(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < minimum or number > maximum:
        raise ValueError(f"{name} out of range")
    return number


def _parse_bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if not is_strict_int(value) or value < minimum or value > maximum:
        raise ValueError(f"{name} out of range")
    return value


def load_v2_profiles_config(config_path: str | Path) -> V2ProfilesConfig:
    """Load and cryptographically verify a pinned speech v2 runtime config."""
    path = Path(config_path)
    if not path.is_absolute():
        path = path.resolve()
    _assert_no_symlink_components(path)
    raw = loads_strict_json(path.read_bytes())
    if not isinstance(raw, dict):
        raise ValueError("v2 config must be a JSON object")
    unknown_top = set(raw.keys()) - CONFIG_KEYS
    if unknown_top:
        raise ValueError("unknown v2 config keys")

    for required in ("worker_executable", "worker_sha256", "ort_library", "ort_sha256", "profiles"):
        if required not in raw:
            raise ValueError(f"v2 config missing {required}")

    worker_exec = raw["worker_executable"]
    worker_sha = raw["worker_sha256"]
    ort_lib = raw["ort_library"]
    ort_sha = raw["ort_sha256"]
    if not isinstance(worker_exec, str) or not isinstance(ort_lib, str):
        raise ValueError("worker_executable and ort_library must be strings")
    if not isinstance(worker_sha, str) or not HEX64_RE.match(worker_sha):
        raise ValueError("invalid worker_sha256")
    if not isinstance(ort_sha, str) or not HEX64_RE.match(ort_sha):
        raise ValueError("invalid ort_sha256")

    worker_path = Path(worker_exec)
    ort_path = Path(ort_lib)
    _assert_no_symlink_components(worker_path)
    _assert_no_symlink_components(ort_path)
    if worker_path.parent != ort_path.parent:
        raise ValueError("ort_library must reside beside worker_executable")

    w_stat = os.lstat(worker_path)
    if not stat.S_ISREG(w_stat.st_mode) or (w_stat.st_mode & 0o111) == 0:
        raise ValueError("worker_executable must be an executable regular file")
    o_stat = os.lstat(ort_path)
    if not stat.S_ISREG(o_stat.st_mode):
        raise ValueError("ort_library must be a regular file")

    w_size, w_actual_sha = _sha256_file_exact(worker_path)
    if "worker_size_bytes" in raw:
        exp_w_size = _parse_bounded_int(raw["worker_size_bytes"], "worker_size_bytes", 1, 1 << 34)
        if w_size != exp_w_size:
            raise ValueError("worker_executable size mismatch")
    if w_actual_sha != worker_sha:
        raise ValueError("worker_executable sha256 mismatch")

    o_size, o_actual_sha = _sha256_file_exact(ort_path)
    if "ort_size_bytes" in raw:
        exp_o_size = _parse_bounded_int(raw["ort_size_bytes"], "ort_size_bytes", 1, 1 << 34)
        if o_size != exp_o_size:
            raise ValueError("ort_library size mismatch")
    if o_actual_sha != ort_sha:
        raise ValueError("ort_library sha256 mismatch")

    pool_size = _parse_bounded_int(raw.get("pool_size", 1), "pool_size", 1, 4)
    num_threads = _parse_bounded_int(raw.get("num_threads", 4), "num_threads", 1, 16)
    max_queue = _parse_bounded_int(raw.get("max_queue", 4), "max_queue", 1, 32)
    startup_timeout_s = _parse_bounded_float(raw.get("startup_timeout_s", 30.0), "startup_timeout_s", 0.5, 300.0)
    request_timeout_s = _parse_bounded_float(raw.get("request_timeout_s", 30.0), "request_timeout_s", 0.1, 120.0)
    shutdown_timeout_s = _parse_bounded_float(raw.get("shutdown_timeout_s", 5.0), "shutdown_timeout_s", 0.1, 30.0)

    profiles_raw = raw["profiles"]
    if not isinstance(profiles_raw, dict) or not profiles_raw:
        raise ValueError("profiles must be a non-empty object")

    profiles: dict[str, V2ProfileSpec] = {}
    for profile_id, entry in profiles_raw.items():
        if not is_safe_plain_name(profile_id):
            raise ValueError("invalid profile_id")
        if not isinstance(entry, dict):
            raise ValueError("profile entry must be an object")
        if set(entry.keys()) - PROFILE_KEYS:
            raise ValueError("unknown profile keys")
        if entry.get("enabled") is not True:
            raise ValueError("disabled profiles must not appear in runtime config")
        adapter = entry.get("adapter")
        spec = adapter_role_spec(adapter)
        assert isinstance(adapter, str)
        precision = entry.get("precision")
        if precision not in ALLOWED_PRECISIONS:
            raise ValueError("unsupported precision")
        gen_dir_str = entry.get("generation_dir")
        if not isinstance(gen_dir_str, str) or not gen_dir_str or "\x00" in gen_dir_str:
            raise ValueError("invalid generation_dir")
        gen_dir = Path(gen_dir_str)
        _assert_no_symlink_components(gen_dir)
        g_stat = os.lstat(gen_dir)
        if not stat.S_ISDIR(g_stat.st_mode):
            raise ValueError("generation_dir must be a directory")
        if _paths_overlap(worker_path.parent, gen_dir):
            raise ValueError("worker executable dir and generation_dir must be disjoint")

        generation_id = entry.get("generation_id")
        if generation_id is not None:
            if not isinstance(generation_id, str) or not HEX64_RE.match(generation_id):
                raise ValueError("invalid generation_id")

        sample_rate = _parse_bounded_int(entry.get("sample_rate"), "sample_rate", CANONICAL_SAMPLE_RATE, CANONICAL_SAMPLE_RATE)
        max_window_samples = _parse_bounded_int(
            entry.get("max_window_samples"), "max_window_samples", 1, spec.max_window_samples
        )
        expected_vocab_size = entry.get("expected_vocab_size")
        if expected_vocab_size is not None:
            expected_vocab_size = _parse_bounded_int(expected_vocab_size, "expected_vocab_size", 1, 10_000_000)
        expected_subsampling_factor = entry.get("expected_subsampling_factor")
        if expected_subsampling_factor is not None:
            expected_subsampling_factor = _parse_bounded_int(
                expected_subsampling_factor, "expected_subsampling_factor", 1, 1024
            )

        members_raw = entry.get("members")
        if not isinstance(members_raw, list):
            raise ValueError("profile members must be a list")
        member_roles: list[Any] = []
        seen_names_lower: set[str] = set()
        members: list[ModelMemberSpec] = []
        for member in members_raw:
            if not isinstance(member, dict) or set(member.keys()) != MEMBER_KEYS:
                raise ValueError("invalid member specification")
            member_roles.append(member["role"])
        validate_adapter_member_roles(adapter, member_roles)
        for member in members_raw:
            role = member["role"]
            filename = member["filename"]
            size_bytes = _parse_bounded_int(member["size_bytes"], "size_bytes", 1, 1 << 34)
            sha256_hex = member["sha256"]
            if not is_safe_plain_name(filename):
                raise ValueError("invalid member filename")
            if filename.lower() in seen_names_lower:
                raise ValueError("duplicate member filename")
            if not isinstance(sha256_hex, str) or not HEX64_RE.match(sha256_hex):
                raise ValueError("invalid member sha256")
            member_path = gen_dir / filename
            _assert_no_symlink_components(member_path)
            m_stat = os.lstat(member_path)
            if not stat.S_ISREG(m_stat.st_mode):
                raise ValueError("member must be a regular file")
            actual_size, actual_sha = _sha256_file_exact(member_path)
            if actual_size != size_bytes or actual_sha != sha256_hex:
                raise ValueError("member size or sha256 mismatch")
            seen_names_lower.add(filename.lower())
            members.append(
                ModelMemberSpec(
                    role=role,
                    filename=filename,
                    size_bytes=size_bytes,
                    sha256=sha256_hex,
                )
            )

        profiles[profile_id] = V2ProfileSpec(
            profile_id=profile_id,
            adapter=adapter,
            precision=precision,
            generation_dir=str(gen_dir),
            generation_id=generation_id,
            sample_rate=sample_rate,
            max_window_samples=max_window_samples,
            expected_vocab_size=expected_vocab_size,
            expected_subsampling_factor=expected_subsampling_factor,
            members=tuple(members),
        )

    return V2ProfilesConfig(
        worker_executable=str(worker_path),
        worker_sha256=worker_sha,
        worker_size_bytes=w_size,
        ort_library=str(ort_path),
        ort_sha256=ort_sha,
        ort_size_bytes=o_size,
        pool_size=pool_size,
        num_threads=num_threads,
        max_queue=max_queue,
        startup_timeout_s=startup_timeout_s,
        request_timeout_s=request_timeout_s,
        shutdown_timeout_s=shutdown_timeout_s,
        profiles=profiles,
    )


def _all_f32le_finite(raw: bytes) -> bool:
    if len(raw) % 4 != 0:
        return False
    if sys.byteorder == "little":
        view = memoryview(raw).cast("f")
        try:
            return all(map(math.isfinite, view))
        finally:
            view.release()
    samples = array.array("f")
    samples.frombytes(raw)
    samples.byteswap()
    return all(map(math.isfinite, samples))


def validate_f32le_audio(
    raw: bytes,
    *,
    max_window_samples: int,
    expected_samples_len: int,
    expected_sha256: str,
) -> tuple[bytes, int]:
    """Validate packed little-endian finite IEEE-754 float32 mono audio bytes."""
    if not raw or len(raw) % 4 != 0:
        raise V2RequestReject(400, "invalid_audio", "invalid float32 audio payload")
    n_samples = len(raw) // 4
    if n_samples > max_window_samples:
        raise V2RequestReject(400, "audio_window_too_long", "audio window exceeds profile maximum samples")
    if n_samples != expected_samples_len:
        raise V2RequestReject(400, "samples_len_mismatch", "audio sample count does not match metadata")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise V2RequestReject(400, "audio_digest_mismatch", "audio payload digest does not match metadata")
    if not _all_f32le_finite(raw):
        raise V2RequestReject(400, "invalid_audio", "audio payload contains non-finite samples")
    return raw, n_samples


def validate_v2_request(
    fields: dict[str, bytes],
    profiles: dict[str, V2ProfileSpec],
) -> tuple[V2RequestMeta, V2ProfileSpec, bytes, int]:
    """Validate strict 2-part multipart fields against enabled speech v2 profiles."""
    if set(fields.keys()) != {"meta", "file"}:
        raise V2RequestReject(400, "invalid_multipart", "multipart body must contain meta and file")

    meta_bytes = fields["meta"]
    if len(meta_bytes) > MAX_V2_META_BYTES:
        raise V2RequestReject(400, "invalid_meta", "meta part exceeds maximum size")
    try:
        meta_obj = loads_strict_json(meta_bytes)
    except (UnicodeDecodeError, ValueError):
        raise V2RequestReject(400, "invalid_meta", "meta part is not valid JSON")

    if not isinstance(meta_obj, dict):
        raise V2RequestReject(400, "invalid_meta", "meta keys do not match contract")
    meta_keys = set(meta_obj.keys())
    if not (META_KEYS <= meta_keys <= META_ALLOWED_KEYS):
        raise V2RequestReject(400, "invalid_meta", "meta keys do not match contract")

    protocol_version = meta_obj["protocol_version"]
    if not is_strict_int(protocol_version):
        raise V2RequestReject(400, "invalid_meta", "protocol_version must be an integer")
    if protocol_version != PROTOCOL_VERSION:
        raise V2RequestReject(400, "protocol_version_unsupported", "unsupported speech protocol version")

    request_id = meta_obj["request_id"]
    profile_id = meta_obj["profile_id"]
    sample_rate = meta_obj["sample_rate"]
    samples_len = meta_obj["samples_len"]
    expected_precision = meta_obj["expected_precision"]
    audio_sha256 = meta_obj["audio_sha256"]

    if not isinstance(request_id, str) or not HEX32_RE.match(request_id):
        raise V2RequestReject(400, "invalid_meta", "invalid request_id")
    if not is_safe_plain_name(profile_id):
        raise V2RequestReject(400, "invalid_meta", "invalid profile_id")
    if not is_strict_int(sample_rate) or sample_rate <= 0:
        raise V2RequestReject(400, "invalid_meta", "invalid sample_rate")
    if not is_strict_int(samples_len) or samples_len < 1:
        raise V2RequestReject(400, "invalid_meta", "invalid samples_len")
    if not isinstance(expected_precision, str) or expected_precision not in ALLOWED_PRECISIONS:
        raise V2RequestReject(400, "invalid_meta", "invalid expected_precision")
    if not isinstance(audio_sha256, str) or not HEX64_RE.match(audio_sha256):
        raise V2RequestReject(400, "invalid_meta", "invalid audio_sha256")

    if "sample_format" in meta_obj:
        sample_format_explicit = True
        raw_sample_format = meta_obj["sample_format"]
        if not isinstance(raw_sample_format, str):
            raise V2RequestReject(400, "invalid_meta", "invalid sample_format")
        if raw_sample_format not in ALLOWED_SAMPLE_FORMATS:
            raise V2RequestReject(400, "sample_format_unsupported", "unsupported audio sample format")
        sample_format = raw_sample_format
    else:
        sample_format_explicit = False
        sample_format = SAMPLE_FORMAT_PCM16_WAV

    profile = profiles.get(profile_id)
    if profile is None:
        raise V2RequestReject(400, "profile_not_supported", "requested speech profile is not enabled")
    if expected_precision != profile.precision:
        raise V2RequestReject(400, "precision_mismatch", "requested timing precision does not match profile")
    if sample_rate != profile.sample_rate:
        raise V2RequestReject(400, "sample_rate_mismatch", "requested sample rate does not match profile")
    if samples_len > profile.max_window_samples:
        raise V2RequestReject(400, "audio_window_too_long", "audio window exceeds profile maximum samples")

    if sample_format == SAMPLE_FORMAT_PCM16_WAV:
        try:
            audio_data, n_samples = parse_canonical_wav(fields["file"])
        except WavReject:
            raise V2RequestReject(400, "invalid_audio", "unsupported audio format")

        if n_samples > profile.max_window_samples:
            raise V2RequestReject(400, "audio_window_too_long", "audio window exceeds profile maximum samples")
        if n_samples != samples_len:
            raise V2RequestReject(400, "samples_len_mismatch", "audio sample count does not match metadata")
        if hashlib.sha256(audio_data).hexdigest() != audio_sha256:
            raise V2RequestReject(400, "audio_digest_mismatch", "audio payload digest does not match metadata")
    else:
        audio_data, n_samples = validate_f32le_audio(
            fields["file"],
            max_window_samples=profile.max_window_samples,
            expected_samples_len=samples_len,
            expected_sha256=audio_sha256,
        )

    meta = V2RequestMeta(
        protocol_version=protocol_version,
        request_id=request_id,
        profile_id=profile_id,
        sample_rate=sample_rate,
        samples_len=samples_len,
        expected_precision=expected_precision,
        audio_sha256=audio_sha256,
        sample_format=sample_format,
        sample_format_explicit=sample_format_explicit,
        audio_prevalidated=(sample_format == SAMPLE_FORMAT_PCM_F32LE),
    )
    return meta, profile, audio_data, n_samples


def pcm16le_to_f32le(pcm_data: bytes) -> bytes:
    """Lossless int16 -> float32 scaling (/ 32768.0) using Python stdlib only."""
    if len(pcm_data) % 2 != 0:
        raise ValueError("odd PCM16 byte length")
    samples_i16 = array.array("h")
    samples_i16.frombytes(pcm_data)
    if sys.byteorder != "little":
        samples_i16.byteswap()
    scale = 1.0 / 32768.0
    samples_f32 = array.array("f", (sample * scale for sample in samples_i16))
    if sys.byteorder != "little":
        samples_f32.byteswap()
    return samples_f32.tobytes()


def validate_decode_payload(
    payload: Any,
    *,
    expected_precision: str,
    samples_len: int,
) -> tuple[str, list[dict[str, Any]]]:
    if not isinstance(payload, dict) or set(payload.keys()) != DECODE_PAYLOAD_KEYS:
        raise SpchProtocolError("invalid decode payload keys")
    if payload["precision"] != expected_precision:
        raise SpchProtocolError("decode payload precision mismatch")
    text = payload["text"]
    fragments = payload["fragments"]
    if not isinstance(text, str) or not isinstance(fragments, list):
        raise SpchProtocolError("invalid decode payload field types")
    if len(fragments) > MAX_V2_FRAGMENTS:
        raise SpchProtocolError("fragment count exceeds bound")

    validated_fragments: list[dict[str, Any]] = []
    previous_start = 0
    joined_parts: list[str] = []
    for item in fragments:
        if not isinstance(item, dict):
            raise SpchProtocolError("invalid fragment keys")
        item_keys = set(item.keys())
        if not (FRAGMENT_REQUIRED_KEYS <= item_keys <= FRAGMENT_KEYS):
            raise SpchProtocolError("invalid fragment keys")
        join_text = item["join"]
        start_sample = item["start_sample"]
        end_sample = item["end_sample"]
        confidence = item.get("confidence")
        if not isinstance(join_text, str) or not join_text:
            raise SpchProtocolError("invalid fragment join")
        if not is_strict_int(start_sample) or not is_strict_int(end_sample):
            raise SpchProtocolError("fragment sample bounds must be integers")
        if start_sample < 0 or end_sample < start_sample or end_sample > samples_len:
            raise SpchProtocolError("fragment sample bounds out of range")
        if start_sample < previous_start:
            raise SpchProtocolError("fragment start samples not monotonic")
        if expected_precision == "token_onset" and start_sample != end_sample:
            raise SpchProtocolError("token_onset fragment must have start_sample == end_sample")
        if confidence is not None:
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                raise SpchProtocolError("invalid fragment confidence")
            conf_float = float(confidence)
            if not math.isfinite(conf_float) or conf_float < 0.0 or conf_float > 1.0:
                raise SpchProtocolError("fragment confidence out of bounds")
            confidence = conf_float
        previous_start = start_sample
        joined_parts.append(join_text)
        validated_fragments.append(
            {
                "join": join_text,
                "start_sample": start_sample,
                "end_sample": end_sample,
                "confidence": confidence,
            }
        )

    if not validated_fragments:
        if text != "":
            raise SpchProtocolError("non-empty text with zero fragments")
    else:
        if text.strip() == "":
            raise SpchProtocolError("empty text with non-empty fragments")
        if "".join(joined_parts).strip() != text.strip():
            raise SpchProtocolError("fragment join reconstruction mismatch")

    return text, validated_fragments


def build_v2_response_bytes(
    meta: V2RequestMeta,
    profile: V2ProfileSpec,
    payload: Any,
) -> bytes:
    """Validate worker DecodePayload and serialize the exact 9-key (legacy) or 10-key HTTP 200 JSON."""
    text, fragments = validate_decode_payload(
        payload,
        expected_precision=profile.precision,
        samples_len=meta.samples_len,
    )
    response_obj: dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": meta.request_id,
        "profile_id": meta.profile_id,
        "sample_rate": meta.sample_rate,
        "samples_len": meta.samples_len,
        "audio_sha256": meta.audio_sha256,
        "precision": profile.precision,
        "text": text,
        "fragments": fragments,
    }
    if meta.sample_format_explicit:
        response_obj["sample_format"] = meta.sample_format
    encoded = json.dumps(response_obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_V2_RESPONSE_BYTES:
        raise SpchProtocolError("serialized response exceeds maximum size")
    return encoded


def encode_spch_frame(kind: int, header_obj: dict[str, Any], body: bytes = b"") -> bytes:
    header_bytes = json.dumps(header_obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if not (1 <= len(header_bytes) <= SPCH_MAX_HEADER_BYTES):
        raise SpchProtocolError("SPCH header length out of bounds")
    if len(body) > SPCH_MAX_REQUEST_BODY_BYTES:
        raise SpchProtocolError("SPCH body length out of bounds")
    return (
        struct.pack(">4sHHI", SPCH_MAGIC, SPCH_VERSION, kind, len(header_bytes))
        + header_bytes
        + struct.pack(">I", len(body))
        + body
    )


def _read_exact(stream: Any, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = stream.read(length - len(chunks))
        if not chunk:
            raise SpchProtocolError("unexpected EOF reading SPCH frame")
        chunks.extend(chunk)
    return bytes(chunks)


def read_spch_frame(stream: Any, *, max_body_bytes: int = SPCH_MAX_BODY_BYTES) -> tuple[int, dict[str, Any], bytes]:
    prefix = _read_exact(stream, 12)
    magic, version, kind, header_len = struct.unpack(">4sHHI", prefix)
    if magic != SPCH_MAGIC:
        raise SpchProtocolError("invalid SPCH magic")
    if version != SPCH_VERSION:
        raise SpchProtocolError("unsupported SPCH version")
    if not (1 <= header_len <= SPCH_MAX_HEADER_BYTES):
        raise SpchProtocolError("invalid SPCH header length")
    header_raw = _read_exact(stream, header_len)
    try:
        header = loads_strict_json(header_raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SpchProtocolError("invalid SPCH header JSON") from exc
    if not isinstance(header, dict):
        raise SpchProtocolError("SPCH header must be a JSON object")
    (body_len,) = struct.unpack(">I", _read_exact(stream, 4))
    header_only_kinds = (SPCH_KIND_OPEN, SPCH_KIND_READY, SPCH_KIND_CLOSE, SPCH_KIND_CLOSE_ACK, SPCH_KIND_ERROR)
    if kind in header_only_kinds and body_len != 0:
        raise SpchProtocolError("header-only SPCH frame carried non-zero body")
    if body_len > max_body_bytes:
        raise SpchProtocolError("SPCH body exceeds maximum bound")
    body = _read_exact(stream, body_len) if body_len else b""
    return kind, header, body


class _ProcessKillGuard:
    """Thread-safe killpg deadline guard for one worker Popen."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self._lock = threading.Lock()
        self._reaped = False
        self._killed_by_timeout = False
        self._timer: threading.Timer | None = None

    @property
    def timed_out(self) -> bool:
        with self._lock:
            return self._killed_by_timeout

    def arm(self, timeout_s: float) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            timer = threading.Timer(max(0.001, timeout_s), self._fire)
            timer.daemon = True
            self._timer = timer
            timer.start()

    def disarm(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    def _fire(self) -> None:
        with self._lock:
            if self._reaped:
                return
            self._killed_by_timeout = True
            self._killpg_locked()

    def kill_now(self) -> None:
        with self._lock:
            if self._reaped:
                return
            self._killpg_locked()

    def mark_reaped(self) -> None:
        with self._lock:
            self._reaped = True
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    def _killpg_locked(self) -> None:
        try:
            os.killpg(self._proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                self._proc.kill()
            except OSError:
                pass


class SpchV1Worker:
    """Single supervised SPCH v1 child worker bound to one enabled profile."""

    def __init__(self, config: V2ProfilesConfig, profile: V2ProfileSpec) -> None:
        self.config = config
        self.profile = profile
        self._proc: subprocess.Popen[bytes] | None = None
        self._guard: _ProcessKillGuard | None = None
        self._next_request_id = 1
        self._closed = False
        self.pid: int | None = None

    def start(self) -> dict[str, Any]:
        worker_dir = str(Path(self.config.worker_executable).parent)
        proc = subprocess.Popen(
            [self.config.worker_executable],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=worker_dir,
            env={"ORT_DISABLE_TELEMETRY": "1"},
            start_new_session=True,
            close_fds=True,
        )
        self._proc = proc
        self.pid = proc.pid
        self._guard = _ProcessKillGuard(proc)
        open_header: dict[str, Any] = {
            "protocol_version": SPCH_VERSION,
            "helper_protocol": HELPER_PROTOCOL,
            "profile_id": self.profile.profile_id,
            "adapter": self.profile.adapter,
            "generation_dir": self.profile.generation_dir,
            "members": [
                {
                    "role": member.role,
                    "filename": member.filename,
                    "size_bytes": member.size_bytes,
                    "sha256": member.sha256,
                }
                for member in self.profile.members
            ],
            "num_threads": self.config.num_threads,
            "sample_rate": self.profile.sample_rate,
            "max_window_samples": self.profile.max_window_samples,
        }
        if self.profile.generation_id is not None:
            open_header["generation_id"] = self.profile.generation_id
        if self.profile.expected_vocab_size is not None:
            open_header["expected_vocab_size"] = self.profile.expected_vocab_size
        if self.profile.expected_subsampling_factor is not None:
            open_header["expected_subsampling_factor"] = self.profile.expected_subsampling_factor

        try:
            kind, header, _body = self._exchange(
                encode_spch_frame(SPCH_KIND_OPEN, open_header),
                timeout_s=self.config.startup_timeout_s,
                max_body_bytes=0,
            )
            if kind == SPCH_KIND_ERROR:
                raise SpchProtocolError("worker rejected open request")
            if kind != SPCH_KIND_READY:
                raise SpchProtocolError("expected SPCH ReadyResponse")
            self._validate_ready_response(header)
            return header
        except Exception:
            self.kill_and_reap()
            raise

    def _validate_ready_response(self, ready: dict[str, Any]) -> None:
        if ready.get("protocol_version") != SPCH_VERSION:
            raise SpchProtocolError("ready protocol_version mismatch")
        if ready.get("helper_protocol") != HELPER_PROTOCOL:
            raise SpchProtocolError("ready helper_protocol mismatch")
        if ready.get("profile_id") != self.profile.profile_id:
            raise SpchProtocolError("ready profile_id mismatch")
        if ready.get("adapter") != self.profile.adapter:
            raise SpchProtocolError("ready adapter mismatch")
        if ready.get("worker_sha256") != self.config.worker_sha256:
            raise SpchProtocolError("ready worker_sha256 mismatch")
        if ready.get("ort_sha256") != self.config.ort_sha256:
            raise SpchProtocolError("ready ort_sha256 mismatch")
        if ready.get("provider") != "cpu":
            raise SpchProtocolError("ready provider must be cpu")
        if ready.get("telemetry_disabled") is not True:
            raise SpchProtocolError("ready telemetry_disabled must be true")
        if ready.get("sample_rate") != self.profile.sample_rate:
            raise SpchProtocolError("ready sample_rate mismatch")
        if ready.get("max_window_samples") != self.profile.max_window_samples:
            raise SpchProtocolError("ready max_window_samples mismatch")
        if not is_strict_int(ready.get("pid")) or ready["pid"] <= 0:
            raise SpchProtocolError("ready pid invalid")
        member_digests = ready.get("member_digests")
        if not isinstance(member_digests, list):
            raise SpchProtocolError("ready member_digests missing")
        if len(member_digests) != len(self.profile.members):
            raise SpchProtocolError("ready member_digests length mismatch")
        expected = {
            (m.role, m.filename, m.size_bytes, m.sha256)
            for m in self.profile.members
        }
        actual: set[tuple[Any, Any, Any, Any]] = set()
        for entry in member_digests:
            if not isinstance(entry, dict) or set(entry.keys()) != MEMBER_KEYS:
                raise SpchProtocolError("invalid member_digests entry")
            actual.add((entry["role"], entry["filename"], entry["size_bytes"], entry["sha256"]))
        if actual != expected:
            raise SpchProtocolError("ready member_digests mismatch")

    def _exchange(self, frame: bytes, *, timeout_s: float, max_body_bytes: int) -> tuple[int, dict[str, Any], bytes]:
        proc = self._proc
        guard = self._guard
        if proc is None or guard is None or proc.stdin is None or proc.stdout is None:
            raise SpchProtocolError("worker process is not running")

        write_error: list[BaseException] = []

        def _writer() -> None:
            try:
                assert proc.stdin is not None
                proc.stdin.write(frame)
                proc.stdin.flush()
            except BaseException as exc:  # noqa: BLE001
                write_error.append(exc)

        guard.arm(timeout_s)
        writer_thread = threading.Thread(target=_writer, daemon=True)
        writer_thread.start()
        try:
            kind, header, body = read_spch_frame(proc.stdout, max_body_bytes=max_body_bytes)
        except BaseException as exc:
            guard.disarm()
            if guard.timed_out:
                writer_thread.join(timeout=1.0)
                raise SpchTimeoutError("worker exchange timed out") from exc
            guard.kill_now()
            writer_thread.join(timeout=1.0)
            raise SpchProtocolError("worker exchange failed") from exc
        else:
            writer_thread.join(timeout=max(0.1, timeout_s))
            guard.disarm()
            if guard.timed_out or writer_thread.is_alive():
                guard.kill_now()
                writer_thread.join(timeout=1.0)
                raise SpchTimeoutError("worker stdin write timed out")
            if write_error:
                raise SpchProtocolError("worker stdin write failed") from write_error[0]
            return kind, header, body

    def decode(
        self,
        audio_data: bytes,
        samples_len: int,
        *,
        timeout_s: float,
        sample_format: str = SAMPLE_FORMAT_PCM16_WAV,
        verified_f32le_sha256: str | None = None,
    ) -> dict[str, Any]:
        if sample_format == SAMPLE_FORMAT_PCM16_WAV:
            f32le = pcm16le_to_f32le(audio_data)
            f32_sha256 = hashlib.sha256(f32le).hexdigest()
        elif sample_format == SAMPLE_FORMAT_PCM_F32LE:
            if not is_strict_int(samples_len) or samples_len < 1 or len(audio_data) != samples_len * 4:
                raise ValueError("invalid finite float32 audio payload")
            f32le = audio_data
            if verified_f32le_sha256 is not None:
                if not isinstance(verified_f32le_sha256, str) or not HEX64_RE.match(verified_f32le_sha256):
                    raise ValueError("invalid verified float32 audio digest")
                f32_sha256 = verified_f32le_sha256
            else:
                if not _all_f32le_finite(audio_data):
                    raise ValueError("invalid finite float32 audio payload")
                f32_sha256 = hashlib.sha256(f32le).hexdigest()
        else:
            raise ValueError(f"unsupported sample_format: {sample_format}")
        req_id = self._next_request_id
        self._next_request_id += 1
        req_header = {
            "request_id": req_id,
            "profile_id": self.profile.profile_id,
            "sample_rate": self.profile.sample_rate,
            "samples_len": samples_len,
            "audio_sha256": f32_sha256,
        }
        kind, resp_header, resp_body = self._exchange(
            encode_spch_frame(SPCH_KIND_DECODE, req_header, f32le),
            timeout_s=timeout_s,
            max_body_bytes=SPCH_MAX_BODY_BYTES,
        )
        if kind == SPCH_KIND_ERROR:
            raise SpchProtocolError("worker returned error response")
        if kind != SPCH_KIND_DECODE_RESP:
            raise SpchProtocolError("expected SPCH DecodeResponse")
        if not DECODE_RESP_HEADER_KEYS.issubset(set(resp_header.keys())):
            raise SpchProtocolError("incomplete DecodeResponseHeader")
        if resp_header.get("request_id") != req_id:
            raise SpchProtocolError("DecodeResponseHeader request_id mismatch")
        if resp_header.get("profile_id") != self.profile.profile_id:
            raise SpchProtocolError("DecodeResponseHeader profile_id mismatch")
        if resp_header.get("samples_len") != samples_len:
            raise SpchProtocolError("DecodeResponseHeader samples_len mismatch")
        if resp_header.get("audio_sha256") != f32_sha256:
            raise SpchProtocolError("DecodeResponseHeader audio_sha256 mismatch")
        try:
            payload = loads_strict_json(resp_body)
        except (UnicodeDecodeError, ValueError) as exc:
            raise SpchProtocolError("invalid DecodePayload JSON") from exc
        if not isinstance(payload, dict):
            raise SpchProtocolError("DecodePayload must be a JSON object")
        return payload

    def kill_and_reap(self) -> None:
        proc = self._proc
        guard = self._guard
        if proc is None:
            return
        try:
            if guard is not None:
                guard.kill_now()
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            proc.wait()
        finally:
            if guard is not None:
                guard.mark_reaped()
            self._proc = None
            self._guard = None
            self.pid = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        guard = self._guard
        if proc is None:
            return
        try:
            if proc.poll() is None and guard is not None:
                kind, _header, _body = self._exchange(
                    encode_spch_frame(SPCH_KIND_CLOSE, {}),
                    timeout_s=self.config.shutdown_timeout_s,
                    max_body_bytes=0,
                )
                if kind == SPCH_KIND_CLOSE_ACK:
                    guard.arm(self.config.shutdown_timeout_s)
                    if proc.stdin is not None:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                    proc.wait()
                    guard.mark_reaped()
                    if proc.stdout is not None:
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                    self._proc = None
                    self._guard = None
                    self.pid = None
                    return
        except Exception:
            pass
        self.kill_and_reap()


class _V2Job:
    def __init__(
        self,
        meta: V2RequestMeta,
        profile: V2ProfileSpec,
        pcm_data: bytes,
        deadline: float,
        cancelled: Callable[[], bool] | None,
    ) -> None:
        self.meta = meta
        self.profile = profile
        self.pcm_data = pcm_data
        self.deadline = deadline
        self.cancelled = cancelled
        self.event = threading.Event()
        self.response_bytes: bytes | None = None
        self.decode_elapsed_s: float = 0.0
        self.error: V2PoolError | None = None


class SpeechV2Pool:
    """Isolated CPU worker pool per enabled profile, independent of Parakeet GPU."""

    def __init__(self, config: V2ProfilesConfig) -> None:
        self.config = config
        self.profiles = dict(config.profiles)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._queues: dict[str, queue.Queue[_V2Job | None]] = {
            profile_id: queue.Queue(maxsize=config.max_queue)
            for profile_id in self.profiles
        }
        self._ready_slots: dict[str, int] = {profile_id: 0 for profile_id in self.profiles}
        self._workers: dict[str, list[SpchV1Worker | None]] = {
            profile_id: [None] * config.pool_size for profile_id in self.profiles
        }
        self._threads: list[threading.Thread] = []
        self._stats: dict[str, int] = {
            "completed": 0,
            "queue_full": 0,
            "not_ready": 0,
            "timed_out": 0,
            "failed": 0,
            "restarted": 0,
            "cancelled_queued": 0,
            "peak_queue_depth": 0,
        }

    def start_and_verify(self) -> None:
        """Synchronously open and self-smoke every profile worker before serving."""
        try:
            for profile_id, profile in self.profiles.items():
                for slot in range(self.config.pool_size):
                    worker = SpchV1Worker(self.config, profile)
                    try:
                        worker.start()
                        self._self_smoke(worker, profile)
                    except Exception:
                        worker.kill_and_reap()
                        raise
                    with self._lock:
                        self._workers[profile_id][slot] = worker
                        self._ready_slots[profile_id] += 1
                    thread = threading.Thread(
                        target=self._worker_loop,
                        args=(profile_id, slot),
                        daemon=True,
                        name=f"speech-v2-{profile_id}-{slot}",
                    )
                    self._threads.append(thread)
                    thread.start()
        except Exception:
            self.close()
            raise

    def _self_smoke(self, worker: SpchV1Worker, profile: V2ProfileSpec) -> None:
        smoke_samples = min(CANONICAL_SAMPLE_RATE, profile.max_window_samples)
        pcm = bytes(smoke_samples * 2)  # <= 1.0 s silence within profile window
        parsed_pcm, n_samples = parse_canonical_wav(build_canonical_wav(pcm))
        payload = worker.decode(
            parsed_pcm,
            n_samples,
            timeout_s=self.config.startup_timeout_s,
        )
        validate_decode_payload(
            payload,
            expected_precision=profile.precision,
            samples_len=n_samples,
        )

    def queue_depth(self) -> int:
        return sum(q.qsize() for q in self._queues.values())

    def is_profile_ready(self, profile_id: str) -> bool:
        with self._lock:
            return self._ready_slots.get(profile_id, 0) > 0

    def qualification_stats(self) -> dict[str, Any]:
        """Isolated in-process telemetry for tests/qualification (never on /metrics)."""
        with self._lock:
            pids: list[int] = []
            for slots in self._workers.values():
                for worker in slots:
                    if worker is not None and worker.pid is not None:
                        pids.append(worker.pid)
            snapshot: dict[str, Any] = dict(self._stats)
            snapshot["ready_slots"] = dict(self._ready_slots)
            snapshot["queue_depth"] = self.queue_depth()
            snapshot["worker_pids"] = pids
            return snapshot

    def submit(
        self,
        meta: V2RequestMeta,
        profile: V2ProfileSpec,
        pcm_data: bytes,
        *,
        timeout_s: float | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> tuple[bytes, float]:
        if self._stop.is_set() or not self.is_profile_ready(profile.profile_id):
            with self._lock:
                self._stats["not_ready"] += 1
            raise V2PoolError(
                503,
                "not_ready",
                "speech v2 worker pool is not ready",
                retry_after="5",
            )
        effective_timeout = self.config.request_timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + effective_timeout
        job = _V2Job(meta, profile, pcm_data, deadline, cancelled)
        target_queue = self._queues[profile.profile_id]
        try:
            target_queue.put_nowait(job)
        except queue.Full:
            with self._lock:
                self._stats["queue_full"] += 1
            raise V2PoolError(
                429,
                "queue_full",
                "speech v2 queue is full",
                retry_after="1",
            )
        depth = self.queue_depth()
        with self._lock:
            if depth > self._stats["peak_queue_depth"]:
                self._stats["peak_queue_depth"] = depth

        remaining = deadline - time.monotonic()
        if not job.event.wait(max(0.0, remaining)):
            # Give the worker loop a short bounded grace to finish kill_and_reap()
            # if the worker's own timer expired at the same instant.
            if not job.event.wait(0.5):
                with self._lock:
                    self._stats["timed_out"] += 1
                raise V2PoolError(504, "request_timeout", "speech v2 decode timed out")
        if job.error is not None:
            raise job.error
        if job.response_bytes is None:
            raise V2PoolError(500, "inference_failed", "speech v2 decode failed")
        return job.response_bytes, job.decode_elapsed_s

    def _respawn_slot(self, profile_id: str, slot: int, profile: V2ProfileSpec) -> SpchV1Worker | None:
        while not self._stop.is_set():
            worker = SpchV1Worker(self.config, profile)
            try:
                worker.start()
                self._self_smoke(worker, profile)
            except Exception:
                worker.kill_and_reap()
                if self._stop.wait(0.25):
                    return None
                continue
            with self._lock:
                self._workers[profile_id][slot] = worker
                self._ready_slots[profile_id] += 1
                self._stats["restarted"] += 1
            return worker
        return None

    def _worker_loop(self, profile_id: str, slot: int) -> None:
        profile = self.profiles[profile_id]
        target_queue = self._queues[profile_id]
        with self._lock:
            worker = self._workers[profile_id][slot]

        try:
            while not self._stop.is_set():
                if worker is None:
                    worker = self._respawn_slot(profile_id, slot, profile)
                    if worker is None:
                        break
                try:
                    job = target_queue.get(timeout=0.1)
                except queue.Empty:
                    continue
                if job is None:
                    break
                if job.cancelled is not None:
                    try:
                        is_cancelled = bool(job.cancelled())
                    except Exception:
                        is_cancelled = False
                    if is_cancelled:
                        with self._lock:
                            self._stats["cancelled_queued"] += 1
                        job.error = V2PoolError(499, "cancelled", "client disconnected")
                        job.event.set()
                        continue
                remaining = job.deadline - time.monotonic()
                if remaining <= 0:
                    job.error = V2PoolError(504, "request_timeout", "speech v2 decode timed out")
                    job.event.set()
                    continue

                started = time.perf_counter()
                try:
                    verified_f32le_sha = (
                        job.meta.audio_sha256
                        if job.meta.sample_format == SAMPLE_FORMAT_PCM_F32LE and job.meta.audio_prevalidated
                        else None
                    )
                    payload = worker.decode(
                        job.pcm_data,
                        job.meta.samples_len,
                        timeout_s=remaining,
                        sample_format=job.meta.sample_format,
                        verified_f32le_sha256=verified_f32le_sha,
                    )
                    response_bytes = build_v2_response_bytes(job.meta, profile, payload)
                except SpchTimeoutError:
                    worker.kill_and_reap()
                    with self._lock:
                        self._workers[profile_id][slot] = None
                        self._ready_slots[profile_id] = max(0, self._ready_slots[profile_id] - 1)
                        self._stats["timed_out"] += 1
                    worker = None
                    job.error = V2PoolError(504, "request_timeout", "speech v2 decode timed out")
                    job.event.set()
                    continue
                except Exception:
                    worker.kill_and_reap()
                    with self._lock:
                        self._workers[profile_id][slot] = None
                        self._ready_slots[profile_id] = max(0, self._ready_slots[profile_id] - 1)
                        self._stats["failed"] += 1
                    worker = None
                    job.error = V2PoolError(500, "inference_failed", "speech v2 decode failed")
                    job.event.set()
                    continue

                job.decode_elapsed_s = time.perf_counter() - started
                job.response_bytes = response_bytes
                with self._lock:
                    self._stats["completed"] += 1
                job.event.set()
        finally:
            if worker is not None:
                worker.close()
                with self._lock:
                    self._workers[profile_id][slot] = None
                    self._ready_slots[profile_id] = max(0, self._ready_slots[profile_id] - 1)

    def close(self) -> None:
        if self._stop.is_set() and not self._threads:
            self._close_unstarted_workers()
            return
        self._stop.set()
        for q in self._queues.values():
            while True:
                try:
                    item = q.get_nowait()
                except queue.Empty:
                    break
                if item is not None:
                    item.error = V2PoolError(503, "not_ready", "speech v2 worker pool closing", retry_after="5")
                    item.event.set()
            try:
                q.put_nowait(None)
            except queue.Full:
                pass
        grace = min(1.0, self.config.shutdown_timeout_s)
        deadline = time.monotonic() + grace
        for thread in self._threads:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                thread.join(timeout=remaining)
        if any(thread.is_alive() for thread in self._threads):
            with self._lock:
                active_workers = [
                    worker
                    for slots in self._workers.values()
                    for worker in slots
                    if worker is not None
                ]
            for worker in active_workers:
                if worker._guard is not None:
                    worker._guard.kill_now()
            for thread in self._threads:
                thread.join(timeout=max(5.0, self.config.shutdown_timeout_s + 2.0))
        self._threads.clear()
        self._close_unstarted_workers()

    def _close_unstarted_workers(self) -> None:
        with self._lock:
            remaining = [
                worker
                for slots in self._workers.values()
                for worker in slots
                if worker is not None
            ]
            for profile_id, slots in self._workers.items():
                self._workers[profile_id] = [None] * len(slots)
                self._ready_slots[profile_id] = 0
        for worker in remaining:
            worker.close()
