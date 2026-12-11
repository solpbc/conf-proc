# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Small, preimage-checked changes to the pinned serving input."""
from __future__ import annotations

import hashlib
from pathlib import Path

OPENAI_PATH = "sgl-workspace/sglang/python/sglang/srt/entrypoints/openai"
PATCHES = (
    ("../http_server.py", "7854f5bec953d0b69874d4220f4982249d24017f2a1225ddd9ea3e5b7ada1d23",
     'def _execute_server_warmup(server_args: ServerArgs):\n    headers = {}',
     'def _execute_server_warmup(server_args: ServerArgs):\n    headers = {"x-sol-device": "0" * 64}'),
    ("protocol.py", "4f4e9714c27509b845f0389528c431ff296de9cfec796fcf91b6e4e77f00a7bc",
     'class PromptTokensDetails(BaseModel):\n    """Details about prompt tokens."""\n\n    cached_tokens: int = 0',
     'class PromptTokensDetails(BaseModel):\n    """Details about prompt tokens."""\n\n    cached_tokens: Optional[int] = None'),
    ("usage_processor.py", "883c4c3ba95eb52fa57d5bf732d128063bac0b032f484776331220f61b7498a5",
     '"""Return PromptTokensDetails only when count > 0 (keeps JSON slim)."""\n        return PromptTokensDetails(cached_tokens=count) if count > 0 else None',
     '"""Return an explicit measurement, including a measured zero."""\n        return PromptTokensDetails(cached_tokens=count)'),
    ("serving_chat.py", "3217a5a23dd0388c9506b80f343c584a9261210c0e0571f7071d6f7e3ee58278",
     ('        reasoning_effort = (', '            extra_key=self._compute_extra_key(request),'),
     ('        cache_labels = raw_request.headers.getlist("x-sol-device") if raw_request is not None else []\n'
      '        if len(cache_labels) != 1 or len(cache_labels[0]) != 64 or any(c not in "0123456789abcdef" for c in cache_labels[0]):\n'
      '            raise ValueError("canonical journal namespace required")\n'
      '        cache_namespace = "spp:" + cache_labels[0]\n'
      '        reasoning_effort = (', '            extra_key=cache_namespace,')),
    # Media in a request must arrive inline. A URL or path in an image, audio or video part is
    # refused before SGLang opens or fetches it.
    ("../../utils/common.py", "edc951a16ab2f64e24e444a90d5372016a8379492a381ccaaad423ee58278426",
     ('def load_audio(\n    audio_file: str, sr: Optional[int] = None, mono: bool = True\n) -> np.ndarray:\n',
      '    # Normalize input: resolve URL / base64 / file:// to bytes or path\n    if isinstance(audio_file, bytes):\n',
      '    if isinstance(image_file, ImageData):\n        image_file = image_file.url\n\n    image = None\n',
      '    """Normalize various image inputs into raw bytes."""\n    if isinstance(image_file, bytes):\n',
      '    if isinstance(video_file, bytes):\n        return video_file\n    elif isinstance(video_file, str):\n'
      '        if video_file.startswith(("http://", "https://")):\n'),
     ('def _inline_media_only(value):\n'
      '    if isinstance(value, str) and not value.startswith("data:"):\n'
      '        raise ValueError("media must be an inline data: URL")\n\n\n'
      'def load_audio(\n    audio_file: str, sr: Optional[int] = None, mono: bool = True\n) -> np.ndarray:\n',
      '    # Normalize input: resolve URL / base64 / file:// to bytes or path\n    _inline_media_only(audio_file)\n    if isinstance(audio_file, bytes):\n',
      '    if isinstance(image_file, ImageData):\n        image_file = image_file.url\n    _inline_media_only(image_file)\n\n    image = None\n',
      '    """Normalize various image inputs into raw bytes."""\n    _inline_media_only(image_file)\n    if isinstance(image_file, bytes):\n',
      '    if isinstance(video_file, bytes):\n        return video_file\n    elif isinstance(video_file, str):\n'
      '        _inline_media_only(video_file)\n        if video_file.startswith(("http://", "https://")):\n')),
    ("../../mem_cache/registry.py", "6612025c4e1fd65e7e3a67415a62b89a58cbc9965d023ee8613dca389b44ec96",
     "        from sglang.srt.mem_cache.mamba_radix_cache import MambaRadixCache\n\n"
     "        return MambaRadixCache(params)",
     "        from sglang.srt.mem_cache.scoped_cache import ScopedMambaCache\n"
     "        from sglang.srt.mem_cache.channel_lease import SchedulerLeases\n"
     "        import pwd\n"
     "        cache = ScopedMambaCache(params)\n"
     "        cache.configure(SchedulerLeases(pwd.getpwnam('spp-gateway').pw_uid))\n"
     "        return cache"),
    ("../../managers/scheduler.py", "261e6b24a1c09c56895b050d08d3bdece19270bc72639a8157af17c3c3563ca4",
     ("        self.session_controller.maybe_reap(now)",
      "        # Route: normal request / session request / session-not-found"),
     ("        self.tree_cache.poll_channels()\n"
      "        self.session_controller.maybe_reap(now)",
      "        key = recv_req.extra_key\n"
      "        if key and key != 'spp:' + '0' * 64 and not self.tree_cache.leases.attach(key):\n"
      "            self.ipc_channels.send_to_tokenizer.send_output(AbortReq(rid=recv_req.rid), recv_req)\n"
      "            return\n"
      "        # Route: normal request / session request / session-not-found")),
)


def replace_pinned(data: bytes, digest: str, before: str | tuple[str, ...], after: str | tuple[str, ...]) -> bytes:
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("serving patch input digest mismatch")
    pairs = [(before, after)] if isinstance(before, str) else list(zip(before, after, strict=True))
    for old_text, new_text in pairs:
        old = old_text.encode()
        if data.count(old) != 1:
            raise ValueError("serving patch input must match exactly once")
        data = data.replace(old, new_text.encode(), 1)
    return data


def apply(root: Path) -> list[dict[str, str]]:
    records = []
    for name, digest, before, after in PATCHES:
        path = root / OPENAI_PATH / name
        patched = replace_pinned(path.read_bytes(), digest, before, after)
        mode = path.stat().st_mode & 0o777
        # Rootfs inputs are hardlinked. Never modify their shared inode.
        path.unlink()
        path.write_bytes(patched)
        path.chmod(mode)
        records.append({"path": str(path.resolve().relative_to(root.resolve())), "input_sha256": digest,
                        "output_sha256": hashlib.sha256(patched).hexdigest()})
    cache_dir = root / OPENAI_PATH / "../../mem_cache"
    source = Path(__file__).resolve().parent
    for module in (source / "scoped_cache.py", source.parent / "channel_lease.py"):
        destination = cache_dir / module.name
        data = module.read_bytes()
        with destination.open("xb") as out:
            out.write(data)
        destination.chmod(0o644)
        records.append({"path": destination.resolve().relative_to(root.resolve()).as_posix(),
                        "output_sha256": hashlib.sha256(data).hexdigest()})
    return records
