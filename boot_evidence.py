# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""One fixed public TPM observation before the gateway accepts connections."""
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

SLOT = 1 << 20
OFFSETS = (4096, 2 << 20)
LIMITS = (16384, 2048, 8192, 524288, 4096, 4096, 4096)
AK = "0x81000003"
CONTROL = "spp-boot-control.service"
RUN = Path("/run/spp-boot-evidence")
EVENTS = Path("/sys/kernel/security/tpm0/binary_bios_measurements")


def require(condition):
    if not condition:
        raise ValueError("invalid qualification medium")


def root_disks():
    root = os.stat("/").st_dev
    pending = [Path("/sys/dev/block") / f"{os.major(root)}:{os.minor(root)}"]
    seen = set()
    while pending:
        node = pending.pop().resolve(strict=True)
        if node not in seen:
            seen.add(node)
            if (node / "partition").exists():
                pending.append(node.parent)
            else:
                pending.extend((node / "slaves").iterdir())
    return seen


def medium():
    candidates = []
    for node in Path("/sys/class/block").glob("sd*"):
        if not re.fullmatch("sd[a-z]+", node.name):
            continue
        address = (node / "device").resolve(strict=True).name
        if re.fullmatch(r"\d+:\d+:\d+:7", address):
            candidates.append(node.resolve(strict=True))
    if len(candidates) != 1:
        return None
    disk, = candidates
    if (disk in root_disks() or (disk / "size").read_text().strip() != "2097152"
            or any(disk.glob("*/partition")) or any((disk / "holders").iterdir())):
        return None
    major, minor = map(int, (disk / "dev").read_text().split(":"))
    return disk.name, os.makedev(major, minor), int((disk / "diskseq").read_text())


def matches(fd, identity):
    info = os.fstat(fd)
    return (stat.S_ISBLK(info.st_mode) and info.st_rdev == identity[1]
            and int.from_bytes(fcntl.ioctl(fd, 0x80081280, bytes(8)), "little") == identity[2]
            and os.lseek(fd, 0, os.SEEK_END) == 1 << 30 and medium() == identity)


def tool(*args):
    subprocess.run(("/usr/bin/" + args[0], *args[1:]), check=True, timeout=6,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prior(data, challenge):
    require(data[:42] == b"SPPRESP1\0" + challenge + b"\0" and data[42] <= 2)
    pos = 43
    fields = []
    for index, cap in enumerate(LIMITS):
        if index == 4:
            digest = sha256(data[:pos]).digest()
        size = int.from_bytes(data[pos:pos+4], "big")
        require(0 <= size <= cap and (size == 0) == (index == 3 and data[42] != 0))
        pos += 4
        fields.append(data[pos:pos+size])
        pos += size
    require(not any(data[pos:]))
    msg, sig, pcrs = fields[-3:]
    require(len(msg) == 145 and msg[:6] == b"\xffTCG\x80\x18" and msg[44:76] == digest)
    require(msg[101:113] == bytes.fromhex("00000001000b03ffffff0020"))
    require(len(sig) == 262 and sig[:6] == bytes.fromhex("0014000b0100"))
    require(len(pcrs) == 1732 and pcrs[:136] == bytes.fromhex("010000000b0003ffffff").ljust(132, b"\0") + b"\3\0\0\0")
    values = bytearray()
    for start in (136, 668, 1200):
        require(pcrs[start:start+4] == b"\x08\0\0\0")
        for pos in range(start+4, start+532, 66):
            require(pcrs[pos:pos+2] == b" \0" and not any(pcrs[pos+34:pos+66]))
            values.extend(pcrs[pos+2:pos+34])
    require(sha256(values).digest() == msg[-32:])
    Path("prior.msg").write_bytes(msg)
    Path("prior.sig").write_bytes(sig)
    tool("tpm2_readpublic", "-c", AK, "-f", "pem", "-o", "ak.pem")
    tool("tpm2_checkquote", "-u", "ak.pem", "-m", "prior.msg", "-s", "prior.sig",
         "-g", "sha256", "-q", digest.hex())


def control():
    flag = RUN / "control"
    flag.touch(exist_ok=False)
    try:
        result = subprocess.run(["/usr/bin/systemctl", "start", CONTROL], timeout=8,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        state = subprocess.check_output(["/usr/bin/systemctl", "show", CONTROL,
                                         "-p", "Result,ExecMainCode,ExecMainStatus"], timeout=3)
        if result.returncode and set(state.splitlines()) == {
                b"Result=exit-code", b"ExecMainCode=1", b"ExecMainStatus=73"}:
            return 73
        return 255
    finally:
        flag.unlink()


def event_log():
    try:
        with EVENTS.open("rb") as stream:
            data = stream.read(LIMITS[3] + 1)
    except OSError:
        return 1, b""
    if len(data) > LIMITS[3]:
        return 2, b""
    return (0, data) if data else (1, b"")


def field(name, limit):
    with open(name, "rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit)
    return frame(data)


def frame(data):
    return len(data).to_bytes(4, "big") + data


def response(index, nonce):
    tool("tpm2_nvread", "-C", "o", "0x01C101D0", "-o", "leaf")
    tool("tpm2_readpublic", "-c", AK, "-f", "tpmt", "-o", "tpmt")
    tool("tpm2_nvread", "-C", "o", "0x01400001", "-o", "hcl")
    state, log = event_log()
    failure = control() if index else 0
    prefix = (b"SPPRESP1" + bytes([index]) + nonce + bytes([failure, state])
              + field("leaf", LIMITS[0]) + field("tpmt", LIMITS[1])
              + field("hcl", LIMITS[2]) + frame(log))
    tool("tpm2_quote", "-c", AK, "-l", "sha256:" + ",".join(map(str, range(24))),
         "-g", "sha256", "-q", sha256(prefix).hexdigest(), "-m", "msg", "-s", "sig", "-o", "pcrs")
    return (prefix + b"".join(field(f, 4096) for f in ("msg", "sig", "pcrs"))).ljust(SLOT, b"\0")


def capture(fd, identity):
    header = os.pread(fd, 4096, 0)
    require(len(header) == 4096 and header[:8] == b"SPPQUAL1" and not any(header[72:]))
    a, b = header[8:40], header[40:72]
    require(any(a) and any(b) and a != b)
    first, second = (os.pread(fd, SLOT, offset) for offset in OFFSETS)
    require(len(first) == SLOT and second == bytes(SLOT))
    index = int(any(first))
    if index:
        prior(first, a)
    record = response(index, (a, b)[index])
    require(matches(fd, identity) and os.pread(fd, 4096, 0) == header
            and os.pread(fd, SLOT, OFFSETS[0]) == first and os.pread(fd, SLOT, OFFSETS[1]) == second)
    require(os.pwrite(fd, record, OFFSETS[index]) == SLOT)
    os.fsync(fd)


def main():
    # Stays in /run across service restarts, including boots with no medium.
    try:
        RUN.mkdir(mode=0o700)
    except FileExistsError:
        return
    identity = medium()
    if identity is None:
        return
    fd = os.open("/dev/" + identity[0], os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if matches(fd, identity):
            with tempfile.TemporaryDirectory(dir=RUN) as work:
                os.chdir(work)
                capture(fd, identity)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError):
        # Rejected or unavailable media cannot take ordinary admission offline.
        # Only two independently authenticated slots count as a successful run.
        raise SystemExit(0)
