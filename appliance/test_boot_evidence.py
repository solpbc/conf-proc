# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Exercise the boot evidence writer with synthetic files only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boot_evidence as boot


class BootEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.header = (b"SPPQUAL1" + b"a" * 32 + b"b" * 32).ljust(4096, b"\0")
        self.disk = tempfile.TemporaryFile(dir=self.root)
        self.addCleanup(self.disk.close)
        self.fd = self.disk.fileno()
        self.disk.truncate(3 << 20)
        os.pwrite(self.fd, self.header, 0)

    def reject(self):
        before = os.pread(self.fd, 3 << 20, 0)
        with patch.object(boot, "tool") as tool, patch.object(boot, "response") as response:
            with self.assertRaises(ValueError):
                boot.capture(self.fd, None)
            tool.assert_not_called()
            response.assert_not_called()
        self.assertEqual(os.pread(self.fd, 3 << 20, 0), before)

    def test_malformed_challenges_and_incomplete_slots(self):
        for bad in (b"x" + self.header[1:], self.header[:-1] + b"x", bytes(4096),
                    self.header[:40] + self.header[8:40] + self.header[72:],
                    self.header[:40].ljust(4096, b"\0")):
            os.pwrite(self.fd, bad, 0)
            self.reject()
        os.pwrite(self.fd, self.header, 0)
        os.pwrite(self.fd, b"x", boot.OFFSETS[1])
        self.reject()
        os.pwrite(self.fd, b"\0", boot.OFFSETS[1])
        for bad in (b"SPP", b"SPPRESP1\0" + b"c"*32, b"SPPRESP1\0" + b"a"*32 + bytes(2) + b"\xff"*4):
            os.pwrite(self.fd, bad, boot.OFFSETS[0])
            self.reject()
        self.disk.truncate(boot.OFFSETS[1])
        self.reject()

    def test_handle_revalidated_and_no_overwrite(self):
        with patch.object(boot, "matches", return_value=False) as valid, \
                patch.object(boot, "response", return_value=b"X"*boot.SLOT):
            with self.assertRaises(ValueError):
                boot.capture(self.fd, "disk")
            valid.assert_called_once_with(self.fd, "disk")
            self.assertEqual(os.pread(self.fd, boot.SLOT, 4096), bytes(boot.SLOT))
            valid.return_value = True
            boot.capture(self.fd, "disk")
            self.assertEqual(os.pread(self.fd, boot.SLOT, 4096), b"X"*boot.SLOT)
            self.assertEqual(os.pread(self.fd, 4096, 0), self.header)
        self.reject()

    def test_late_attach_and_restart_do_not_rearm(self):
        with patch.object(boot, "RUN", self.root/"attempt"), \
                patch.object(boot, "medium", side_effect=[None, "late"]) as medium, \
                patch.object(boot, "capture") as capture:
            boot.main()
            boot.main()
            medium.assert_called_once()
            capture.assert_not_called()

    def test_only_unique_unpartitioned_non_root_lun(self):
        devices = self.root/"disks"
        devices.mkdir()
        a = devices/"sda"
        a.mkdir()
        (a/"holders").mkdir()
        (a/"device").symlink_to("../2:0:0:7")
        (devices/"2:0:0:7").mkdir()
        for name, value in (("dev","8:0"), ("diskseq","11"), ("size","2097152")):
            (a/name).write_text(value)
        with patch.object(boot, "Path", return_value=devices), patch.object(boot, "root_disks") as roots:
            roots.return_value = {a}
            self.assertIsNone(boot.medium())
            roots.return_value = set()
            self.assertEqual(boot.medium(), ("sda", os.makedev(8,0), 11))
            (a/"sda1").mkdir()
            (a/"sda1/partition").touch()
            self.assertIsNone(boot.medium())
            (a/"sda1/partition").unlink()
            (a/"holders/dm-0").touch()
            self.assertIsNone(boot.medium())
            (a/"holders/dm-0").unlink()
            (a/"size").write_text("1024")
            self.assertIsNone(boot.medium())
            (a/"size").write_text("2097152")
            (devices/"sdb").symlink_to(a)
            self.assertIsNone(boot.medium())

    def test_wrong_device_never_reaches_capture(self):
        with patch.object(boot, "RUN", self.root/"attempt"), \
                patch.object(boot, "medium", return_value=("sda", 1, 2)), \
                patch.object(os, "open", return_value=os.dup(self.fd)) as op, \
                patch.object(boot, "capture") as capture:
            boot.main()
            self.assertEqual(op.call_args.args[0], "/dev/sda")
            capture.assert_not_called()

    def test_failure_timeout_and_wrong_status(self):
        with patch.object(boot, "RUN", self.root), patch.object(subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired("control", 1)
            with self.assertRaises(subprocess.TimeoutExpired):
                boot.control()
            self.assertFalse((self.root/"control").exists())
            run.side_effect = None
            with patch.object(subprocess, "check_output", return_value=b"Result=timeout\nExecMainCode=1\nExecMainStatus=73"):
                self.assertEqual(boot.control(), 255)

    def test_tpm_failure_cannot_write(self):
        with patch.object(boot, "tool", side_effect=subprocess.TimeoutExpired("quote", 1)), \
                patch.object(os, "pwrite") as write, patch.object(boot, "control") as control:
            with self.assertRaises(subprocess.TimeoutExpired):
                boot.capture(self.fd, None)
            write.assert_not_called()
            control.assert_not_called()

    def test_event_log_is_whole_or_absent(self):
        with patch.object(boot, "EVENTS", self.root/"log"):
            self.assertEqual(boot.event_log(), (1, b""))
            boot.EVENTS.write_bytes(b"e"*524288)
            self.assertEqual(boot.event_log(), (0, b"e"*524288))
            boot.EVENTS.write_bytes(b"e"*524289)
            self.assertEqual(boot.event_log(), (2, b""))


if __name__ == "__main__":
    unittest.main()
