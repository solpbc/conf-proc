# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Preimage-checked opt-in speech v2 gateway generator.

Derives ``/opt/conf-proc/ratls_gateway_v2.py`` from the baseline
``ratls_gateway.py`` during opt-in ``--speech-v2-manifest`` appliance staging
without altering default production inputs or duplicating the relay loop.
"""

from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import tempfile
from typing import Final

from sglang_patches import replace_pinned

GATEWAY_SOURCE_NAME: Final = "ratls_gateway.py"
GATEWAY_STAGED_NAME: Final = "ratls_gateway_v2.py"
GATEWAY_STAGED_REL: Final = f"opt/conf-proc/{GATEWAY_STAGED_NAME}"

# Exact SHA-256 of the reviewed baseline ratls_gateway.py.
# Any baseline change to ratls_gateway.py intentionally fails opt-in staging
# until this delta is reviewed and rebased against the updated relay.
GATEWAY_INPUT_SHA256: Final = (
    "8c1d3bbbf544a7488f8e39c77f9087d1e36f3af7ec690c13442719f0dfa201b6"
)

GATEWAY_PATCH_BEFORE: Final = (
    "MAX_AUDIO_BODY_BYTES = 11 * 1024 * 1024\n",
    "def _audio_duration(headers: dict[bytes, list[bytes]]) -> int:\n"
    "    values = headers.get(b\"x-sol-audio-milliseconds\", [])\n"
    "    if len(values) == 1 and re.fullmatch(rb\"[0-9]{1,6}\", values[0]):\n"
    "        value = int(values[0])\n"
    "        if value <= 330_000:\n"
    "            return value\n"
    "    return 330_000\n",
    "    channel_started: float,\n"
    "    tally: ChatTally,\n"
    "    allowance: Allowance,\n"
    ") -> None:\n",
    "        if (method, path) == (b\"POST\", b\"/v1/chat/completions\"):\n"
    "            target = default_upstream\n"
    "            is_audio = False\n"
    "        elif (method, path) == (b\"POST\", b\"/v1/audio/transcriptions\") and audio_upstream is not None:\n"
    "            target = audio_upstream\n"
    "            is_audio = True\n",
    "        if is_audio and body_length > MAX_AUDIO_BODY_BYTES:\n"
    "            # Relay-level reject-before-read (see MAX_AUDIO_BODY_BYTES): the\n"
    "            # upstream is never opened, and the body is never forwarded.\n",
    "        work_started, completed, status, duration_ms, walker = False, False, 0, 330_000, None\n",
    "                    duration_ms = _audio_duration(response_headers)\n",
    "        admission_timeout: float = DEFAULT_ADMISSION_TIMEOUT_SECONDS,\n"
    "        tally: ChatTally | None = None,\n"
    "        status_cache: ProofCache | None = None,\n"
    "    ) -> None:\n",
    "        self.socket_timeout = socket_timeout\n"
    "        self.audio_upstream = audio_upstream\n",
    "                channel_started,\n"
    "                self.server.tally,\n"
    "                self.server.allowance,\n"
    "            )\n",
    "        help=\"route /v1/audio/* to this loopback upstream (enables the \"\n"
    "        \"per-request HTTP relay; omit for the single-upstream opaque tunnel)\",\n"
    "    )\n",
    "            admission_timeout=args.admission_timeout_seconds,\n"
    "            tally=tally,\n"
    "            status_cache=status_cache,\n"
    "        ) as server:\n",
)

GATEWAY_PATCH_AFTER: Final = (
    "MAX_AUDIO_BODY_BYTES = 11 * 1024 * 1024\n"
    "# Mirrors asr_shim_v2.MAX_V2_REQUEST_BYTES and speech_v2_wire.MAX_V2_WINDOW_MS.\n"
    "MAX_AUDIO_V2_BODY_BYTES = 2 * 1024 * 1024\n"
    "MAX_AUDIO_V2_FALLBACK_MS = 15000\n",
    "def _audio_duration(headers: dict[bytes, list[bytes]], max_ms: int = 330_000) -> int:\n"
    "    values = headers.get(b\"x-sol-audio-milliseconds\", [])\n"
    "    if len(values) == 1 and re.fullmatch(rb\"[0-9]{1,6}\", values[0]):\n"
    "        value = int(values[0])\n"
    "        if value <= max_ms:\n"
    "            return value\n"
    "    return max_ms\n",
    "    channel_started: float,\n"
    "    tally: ChatTally,\n"
    "    allowance: Allowance,\n"
    "    enable_audio_v2: bool = False,\n"
    ") -> None:\n",
    "        if (method, path) == (b\"POST\", b\"/v1/chat/completions\"):\n"
    "            target = default_upstream\n"
    "            is_audio = False\n"
    "            is_audio_v2 = False\n"
    "            audio_body_cap = MAX_AUDIO_BODY_BYTES\n"
    "        elif (method, path) == (b\"POST\", b\"/v1/audio/transcriptions\") and audio_upstream is not None:\n"
    "            target = audio_upstream\n"
    "            is_audio = True\n"
    "            is_audio_v2 = False\n"
    "            audio_body_cap = MAX_AUDIO_BODY_BYTES\n"
    "        elif (\n"
    "            enable_audio_v2\n"
    "            and (method, path) == (b\"POST\", b\"/v2/audio/transcriptions\")\n"
    "            and audio_upstream is not None\n"
    "        ):\n"
    "            target = audio_upstream\n"
    "            is_audio = True\n"
    "            is_audio_v2 = True\n"
    "            audio_body_cap = MAX_AUDIO_V2_BODY_BYTES\n",
    "        if is_audio and body_length > audio_body_cap:\n"
    "            # Relay-level reject-before-read: the upstream is never opened,\n"
    "            # and the body is never forwarded.\n",
    "        audio_max_ms = MAX_AUDIO_V2_FALLBACK_MS if is_audio_v2 else 330_000\n"
    "        work_started, completed, status, duration_ms, walker = False, False, 0, audio_max_ms, None\n",
    "                    duration_ms = _audio_duration(response_headers, max_ms=audio_max_ms)\n",
    "        admission_timeout: float = DEFAULT_ADMISSION_TIMEOUT_SECONDS,\n"
    "        tally: ChatTally | None = None,\n"
    "        status_cache: ProofCache | None = None,\n"
    "        enable_audio_v2: bool = False,\n"
    "    ) -> None:\n",
    "        self.socket_timeout = socket_timeout\n"
    "        self.audio_upstream = audio_upstream\n"
    "        self.enable_audio_v2 = enable_audio_v2\n",
    "                channel_started,\n"
    "                self.server.tally,\n"
    "                self.server.allowance,\n"
    "                self.server.enable_audio_v2,\n"
    "            )\n",
    "        help=\"route /v1/audio/* to this loopback upstream (enables the \"\n"
    "        \"per-request HTTP relay; omit for the single-upstream opaque tunnel)\",\n"
    "    )\n"
    "    parser.add_argument(\n"
    "        \"--enable-audio-v2\",\n"
    "        action=\"store_true\",\n"
    "        help=\"opt-in: route POST /v2/audio/transcriptions to the audio upstream\",\n"
    "    )\n",
    "            admission_timeout=args.admission_timeout_seconds,\n"
    "            tally=tally,\n"
    "            status_cache=status_cache,\n"
    "            enable_audio_v2=args.enable_audio_v2,\n"
    "        ) as server:\n",
)


def _assert_no_symlink_under(root: Path, rel: Path) -> None:
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"symlink prohibited in staging path: {current}")


def render_gateway_v2(source_bytes: bytes) -> tuple[bytes, dict[str, str]]:
    """Apply the preimage-pinned speech v2 delta and syntax-check under Python 3.10."""
    patched = replace_pinned(
        source_bytes,
        GATEWAY_INPUT_SHA256,
        GATEWAY_PATCH_BEFORE,
        GATEWAY_PATCH_AFTER,
    )
    text = patched.decode("utf-8")
    ast.parse(text, filename=GATEWAY_STAGED_NAME, feature_version=(3, 10))
    compile(patched, GATEWAY_STAGED_NAME, "exec")
    record = {
        "source": GATEWAY_SOURCE_NAME,
        "path": GATEWAY_STAGED_REL,
        "input_sha256": GATEWAY_INPUT_SHA256,
        "output_sha256": hashlib.sha256(patched).hexdigest(),
    }
    return patched, record


def prepare_gateway_v2(tree: Path, repo: Path) -> tuple[bytes, dict[str, str]]:
    """Validate repo and pre-staged baseline gateway inputs without writing to tree."""
    repo_src = repo / GATEWAY_SOURCE_NAME
    if repo_src.is_symlink():
        raise ValueError(f"repo gateway source must not be a symlink: {repo_src}")
    if not repo_src.is_file():
        raise ValueError(f"repo gateway source missing: {repo_src}")

    _assert_no_symlink_under(tree, Path("opt/conf-proc"))
    conf_proc_dir = tree / "opt/conf-proc"
    staged_base = conf_proc_dir / GATEWAY_SOURCE_NAME
    if staged_base.is_symlink():
        raise ValueError(f"pre-staged gateway must not be a symlink: {staged_base}")
    if not staged_base.is_file():
        raise ValueError(f"pre-staged baseline gateway missing: {staged_base}")

    staged_v2 = conf_proc_dir / GATEWAY_STAGED_NAME
    if staged_v2.exists() or staged_v2.is_symlink():
        raise ValueError(f"opt-in staged gateway already exists: {staged_v2}")

    repo_bytes = repo_src.read_bytes()
    staged_bytes = staged_base.read_bytes()
    if staged_bytes != repo_bytes:
        raise ValueError("pre-staged baseline gateway diverges from repository source")

    return render_gateway_v2(repo_bytes)


def write_gateway_v2(tree: Path, patched_bytes: bytes) -> Path:
    """Atomically write the derived speech v2 gateway into ``tree/opt/conf-proc``."""
    _assert_no_symlink_under(tree, Path("opt/conf-proc"))
    conf_proc_dir = tree / "opt/conf-proc"
    dest = conf_proc_dir / GATEWAY_STAGED_NAME
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"opt-in staged gateway already exists: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=".ratls_gateway_v2.", dir=str(conf_proc_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(patched_bytes)
        tmp_path.chmod(0o644)
        tmp_path.replace(dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest
