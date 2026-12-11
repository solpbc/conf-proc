# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Confirm the measured kernel's integrity policy before starting GPU work."""
import errno
import os
from pathlib import Path
import stat
import time


def main():
    if "[integrity]" not in Path("/sys/kernel/security/lockdown").read_text().split():
        raise SystemExit("kernel integrity lockdown is required")
    device = Path("/dev/port")
    info = device.stat()
    if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(1, 4):
        raise SystemExit("kernel port device unavailable")
    capabilities = next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                        if line.startswith("CapEff:"))
    if not int(capabilities, 16) & (1 << 17):  # CAP_SYS_RAWIO
        raise SystemExit("missing capability for integrity check")

    # Require the lockdown hook's own message for this open. A missing node,
    # ordinary file permissions or a device-cgroup denial cannot satisfy it.
    Path("/proc/self/comm").write_text("spp-lock-test")
    # Lockdown notices share a kernel rate limiter. Allow it to refill at boot.
    for attempt in range(3):
        if observe_denial(device):
            return
        if attempt < 2:
            time.sleep(6)
    raise SystemExit("missing kernel lockdown denial")


def observe_denial(device):
    with open("/dev/kmsg", "rb", buffering=0, opener=lambda p, f: os.open(p, f | os.O_NONBLOCK)) as messages:
        os.lseek(messages.fileno(), 0, os.SEEK_END)
        try:
            fd = os.open(device, os.O_RDONLY | os.O_CLOEXEC)
        except OSError as refusal:
            if refusal.errno != errno.EPERM:
                raise
        else:
            os.close(fd)  # No port I/O is performed.
            raise SystemExit("kernel permitted the integrity check operation")
        for _ in range(256):
            record = messages.read(8192)
            if not record:
                break
            if b";Lockdown: spp-lock-test: /dev/mem,kmem,port is restricted" in record:
                return True
    return False


if __name__ == "__main__":
    main()
