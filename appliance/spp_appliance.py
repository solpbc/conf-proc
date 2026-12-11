#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Public SPP sealed appliance build recipe."""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from typing import Final

BUILD_DIR: Final = Path(__file__).resolve().parent
REPO: Final = BUILD_DIR.parent
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))

import spp_disk
import spp_layout
from spp_image_sbom import generate_image_sbom
from spp_image_sbom_check import check_image_sbom

BUILD_EPOCH: Final = spp_disk.BUILD_EPOCH
KERNEL_RELEASE: Final = "6.8.0-1071-azure-fde"
R1_MODULES: Final = ("dm-bufio.ko", "dm-verity.ko")
PARAKEET_SHA: Final = "3cbdc85877e668ca7b82d0d56770eb1fac76691f55d6b97545e8d61ca588d10d"

# "prodtrace" is the production image plus one diagnostic unit that copies service state and
# journal tails to the serial port. It is for debugging a production boot on hardware: its
# measurements differ from prod's, and it is never published or pinned.
PROD_STAGES: Final = ("prod", "prodtrace")

TRACE_UNIT: Final = """[Unit]
Description=SPP diagnostic: service state and journal tails to the serial port (prodtrace only)
After=multi-user.target
[Service]
Type=simple
ExecStart=/opt/spp/trace-report.sh
[Install]
WantedBy=multi-user.target
"""

TRACE_SH: Final = """#!/bin/bash
# prodtrace only: never halts. Content-free by construction of the services' own logging.
report() {
  exec 3>/dev/ttyS0
  {
    echo; echo "==== SPP-TRACE $1 uptime=$(cut -d' ' -f1 /proc/uptime) ===="
    for u in spp-egress spp-gpu-bringup sglang spp-asr spp-gateway systemd-networkd; do
      echo "unit $u: active=$(systemctl is-active $u.service) result=$(systemctl show -p Result --value $u.service) restarts=$(systemctl show -p NRestarts --value $u.service)"
      pid=$(systemctl show -p MainPID --value $u.service)
      if [ "$pid" != 0 ] && [ -r "/proc/$pid/status" ]; then
        grep -E '^(Name|Uid|Gid|CapEff|NoNewPrivs):' "/proc/$pid/status"
      fi
    done
    echo "-- listeners --"; ss -ltnp 2>&1
    echo "-- egress --"; nft list ruleset 2>&1
    echo "-- local synthetic-workload metrics --"
    /usr/bin/python3 /opt/spp/trace-metrics.py
    echo "-- addr --"; ip -brief addr 2>&1
    echo "-- mem --"; free -m 2>&1 | head -3
    echo "-- gpu --"; nvidia-smi --query-gpu=memory.used,memory.total --format=csv 2>&1 | head -3
    nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv 2>&1 | head -6
    for u in spp-asr sglang spp-gateway spp-gpu-bringup systemd-networkd spp-egress; do
      echo "-- journal $u --"; journalctl -u $u.service --no-pager -n 40 -o short-monotonic 2>&1 | tail -40
    done
    echo "==== SPP-TRACE-END $1 ===="
  } >&3 2>&1
  exec 3>&-
}
sleep 480; report t8
sleep 720; report t20
sleep 300; report before-asr-restart
systemctl restart spp-asr.service
sleep 300; report after-asr-restart
systemctl restart spp-gateway.service
sleep 300; report after-gateway-restart
sleep 300; report t40
"""

TRACE_METRICS: Final = """#!/usr/bin/python3
# Use diagnostic images only with synthetic qualification traffic. This exporter
# is never installed in the serving image.
import urllib.request
ports = set()
with open('/proc/net/tcp') as table:
    for line in list(table)[1:]:
        fields = line.split()
        address, port = fields[1].split(':')
        if address == '0100007F' and fields[3] == '0A':
            ports.add(int(port, 16))
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for port in sorted(ports):
    try:
        with opener.open(f'http://127.0.0.1:{port}/metrics', timeout=3) as response:
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError('metrics exceed diagnostic bound')
            print(f'metrics-port={port} status={response.status}')
            print(body.decode('utf-8'))
    except Exception as error:
        print(f'metrics-port={port} unavailable={type(error).__name__}')
"""

NFT_RULESET: Final = """table inet spp_filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ip protocol tcp ip hdrlength > 5 drop
        iif "lo" accept
        ct state established,related accept
        udp sport 67 udp dport 68 accept
        tcp dport 9443 accept
    }
    chain output {
        type filter hook output priority 0; policy drop;
        socket cgroupv2 level 1 "sppcontent.slice" oif "lo" tcp dport { 9100, 9443 } drop
        oif "lo" accept
        socket cgroupv2 level 1 "sppcontent.slice" drop
        ct state established,related accept
        udp sport 68 udp dport 67 accept
        ip daddr 168.63.129.16 udp dport 53 accept
        ip daddr 168.63.129.16 tcp dport 53 accept
        socket cgroupv2 level 1 "sppgateway.slice" tcp dport 443 accept
    }
}
"""

UNIT_EGRESS: Final = """[Unit]
Description=SPP egress nftables filter
DefaultDependencies=no
# The rules match these slices by cgroup, which nft resolves at load: start them first so their
# (empty) cgroups exist. SGLang and ASR run in sppcontent.slice; the gateway in sppgateway.slice.
Requires=sppcontent.slice sppgateway.slice
After=local-fs.target systemd-modules-load.service sppcontent.slice sppgateway.slice
Wants=network-pre.target
Before=network-pre.target spp-gateway.service spp-asr.service sglang.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/spp-egress.nft
[Install]
WantedBy=multi-user.target
"""

JOURNALD_DROPIN: Final = """[Journal]
Storage=volatile
ForwardToConsole=no
ForwardToSyslog=no
RuntimeMaxUse=16M
"""

SYSCTL_DROPIN: Final = """kernel.core_pattern=|/bin/false
"""

# The serving image's base (a container rootfs) configures no network at all: networkd is present
# but disabled, no .network file matches the NIC, and /etc/resolv.conf is empty. The appliance
# takes one DHCPv4 lease on Azure's synthetic NIC and resolves through the platform resolver, the
# only DNS server the egress policy admits.
NETWORKD_CONF: Final = """[Match]
Driver=hv_netvsc

[Network]
DHCP=ipv4
LinkLocalAddressing=no
IPv6AcceptRA=no

[DHCPv4]
ClientIdentifier=mac
UseDNS=no
UseNTP=no
UseHostname=no
"""

RESOLV_CONF: Final = "nameserver 168.63.129.16\n"

UNIT_GATEWAY: Final = """[Unit]
Description=SPP RA-TLS gateway (:9443)
After=network.target
[Service]
Environment=PYTHONPATH=/opt/conf-proc:/opt/spp/pydeps
RuntimeDirectory=gw
RuntimeDirectoryMode=0700
Environment=TMPDIR=/run/gw
ExecStart=/usr/bin/python3 /opt/conf-proc/ratls_gateway.py --listen-host 0.0.0.0 --listen-port 9443 --upstream-host 127.0.0.1 --upstream-port 8000 --audio-upstream-host 127.0.0.1 --audio-upstream-port 8100 --collector-command /opt/conf-proc/run-collector.sh --entitlement-url https://services.solstone.app/spp/authorize --entitlement-timeout 10 --metrics-host 127.0.0.1 --metrics-port 9100 --status-proofs
Restart=no
[Install]
WantedBy=multi-user.target
"""

# The evidence collector shares the unprivileged gateway identity and its TPM device group.
# Its pinned dependencies sit in their own tree, ahead of the SGLang base; the vendor
# GPU verifier opens verifier.log in its working directory, which must therefore be tmpfs; and the
# quote carries the fourteen-register selection the owner appraises, not the running engine's ten.
COLLECTOR_SH: Final = """#!/bin/sh
set -eu
mkdir -p /run/gw/collector
cd /run/gw/collector
exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/run/gw \\
  PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/opt/spp/collector-site \\
  SPP_NVIDIA_VERIFIER_SRC=/opt/spp/collector-site SPP_VCEK_CACHE_DIR=/run/gw/vcek-cache \\
  SPP_PCR_LIST=sha256:0,2,4,7,8,9,11,12,13,14,15,16,22,23 \\
  /usr/bin/python3 /opt/conf-proc/ratls_collector.py
"""

UNIT_REPORT: Final = """[Unit]
Description=SPP R1 stage-1b boot report
After=multi-user.target
[Service]
# Type=simple: systemd marks the service started the instant it forks, so the
# boot transaction completes and systemd does NOT paint a per-second job-running
# spinner to the serial console for the report's whole (minutes-long) runtime.
# On the H100 boot that spinner produced ~144 KB and truncated the evidence.
Type=simple
ExecStart=/opt/spp/r1-report.sh
[Install]
WantedBy=multi-user.target
"""

REPORT_SH: Final = """#!/bin/bash
# SPP R1 stage-1b boot proof: sample the sealed appliance's service states, then power off.
exec >/dev/ttyS0 2>&1
sleep 35
echo
echo "==== SPP-R1-1B-REPORT ===="
echo "systemd: $(systemctl is-system-running 2>&1)"
echo "default target: $(systemctl get-default 2>&1)"
for u in spp-gateway spp-asr sglang; do
  echo "unit ${u}: active=$(systemctl is-active ${u}.service 2>&1) result=$(systemctl show -p Result --value ${u}.service 2>&1)"
done
echo "-- listening sockets --"; ss -ltnp 2>/dev/null | grep -E ':9443|:8100|:8000' || echo "(none of 9443/8100/8000 listening)"
echo "-- gateway last log --"; journalctl -u spp-gateway.service --no-pager -n 6 2>/dev/null | tail -6
echo "-- asr last log (expect CC-gate fail-closed) --"; journalctl -u spp-asr.service --no-pager -n 4 2>/dev/null | tail -4
echo "-- operator doors --"; echo "sshd present: $([ -e /usr/sbin/sshd ] && echo YES || echo no)"; echo "root fs rw: $(awk '$2=="/"{print $4}' /proc/mounts | head -1)"
echo "==== SPP-R1-1B-DONE, powering off ===="
sync
systemctl poweroff -f
"""

STAGE_MODEL_SH: Final = """#!/bin/bash
# Stage the sealed model from the (verity-measured, read-only) squashfs into tmpfs
# before SGLang starts. The confidential VM disk is latency-bound at queue depth 1, so
# copy every file CONCURRENTLY to raise queue depth and use the disk's burst IOPS; the
# larger squashfs block size (-b 1M) cuts the per-MB I/O count. SGLang then mmaps from RAM.
set -u
echo SPP-STAGE-COPY-BEGIN
mkdir -p /dev/shm/qwen
for f in /opt/models/qwen/*; do cp -a "$f" /dev/shm/qwen/ & done
wait
echo "SPP-STAGE-COPY-DONE files=$(ls /dev/shm/qwen | wc -l) bytes=$(du -sb /dev/shm/qwen | cut -f1)"
"""

UNIT_GPU_BRINGUP: Final = """[Unit]
Description=SPP confidential-GPU bring-up (load nvidia CC modules, set ready)
After=basic.target
Before=sglang.service spp-asr.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/spp/gpu-bringup.sh
[Install]
WantedBy=multi-user.target
"""

UNIT_SGLANG: Final = """[Unit]
Description=SPP SGLang inference server (:8000)
After=network.target spp-gpu-bringup.service
[Service]
WorkingDirectory=/opt/sglang
Environment=LD_LIBRARY_PATH=/usr/local/cuda-13.0/lib64:/usr/local/cuda-13.0/targets/x86_64-linux/lib:/usr/lib/x86_64-linux-gnu:/usr/local/lib/python3.12/dist-packages/torch/lib
Environment=CUDA_HOME=/usr/local/cuda-13.0
Environment=PATH=/usr/local/cuda-13.0/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RuntimeDirectory=sglang
Environment=HF_HUB_OFFLINE=1
Environment=TRANSFORMERS_OFFLINE=1
Environment=SGLANG_VLM_CACHE_SIZE_MB=0
Environment=HOME=/run/sglang
Environment=TMPDIR=/run/sglang
Environment=XDG_CACHE_HOME=/run/sglang/.cache
Environment=HF_HOME=/run/sglang/hf
Environment=TORCHINDUCTOR_CACHE_DIR=/run/sglang/inductor
Environment=TRITON_CACHE_DIR=/run/sglang/triton
Environment=OUTLINES_CACHE_DIR=/run/sglang/outlines
TimeoutStartSec=2400
ExecStartPre=/opt/spp/stage-model.sh
ExecStart=/usr/bin/python3 -m sglang.launch_server --model-path /dev/shm/qwen --served-model-name Qwen/Qwen3.5-4B --host 127.0.0.1 --port 8000 --mem-fraction-static 0.80 --context-length 262144 --max-prefill-tokens 262144 --chunked-prefill-size 16384 --grammar-backend xgrammar --mm-process-config '{"image":{"min_pixels":65536,"max_pixels":3686400}}' --stream-response-default-include-usage --enable-cache-report
Restart=no
[Install]
WantedBy=multi-user.target
"""

UNIT_ASR: Final = """[Unit]
Description=SPP ASR sidecar (parakeet, loopback 8100)
After=network.target
[Service]
Environment=PYTHONPATH=/opt/asr-site-packages
Environment=LD_LIBRARY_PATH=/opt/asr-libs
Environment=HF_HUB_OFFLINE=1
Environment=TRANSFORMERS_OFFLINE=1
RuntimeDirectory=asr
Environment=HOME=/run/asr
Environment=TMPDIR=/run/asr
Environment=HF_HOME=/run/asr/hf
Environment=XDG_CACHE_HOME=/run/asr/.cache
ExecStart=/opt/asr-root/usr/bin/python3.10 /opt/conf-proc/asr_shim.py --host 127.0.0.1 --port 8100 --model-path /opt/spp-asr/parakeet-tdt-0.6b-v3.nemo --model-sha256 %s
Restart=no
[Install]
WantedBy=multi-user.target
""" % PARAKEET_SHA


def canonical_dumps(value: object) -> str:
    return json.dumps(value, indent=1, sort_keys=True) + "\n"


def _require(unit: str, deps: str, slice_name: str) -> str:
    # prod only: the serving units come back after a crash (same measured code), where the
    # qualification stages kept Restart=no so a failure stayed visible in their report.
    unit = unit.replace("[Unit]\n", f"[Unit]\nRequires={deps}\nAfter={deps}\n", 1)
    unit = unit.replace("Restart=no\n", "Restart=on-failure\nRestartSec=5\n", 1)
    return unit.replace("[Service]\n", f"[Service]\nSlice={slice_name}\n", 1)


SLICE_UNITS: Final = {
    "sppcontent.slice": "[Unit]\nDescription=SPP content-handling services (no egress beyond loopback)\n",
    "sppgateway.slice": "[Unit]\nDescription=SPP gateway and fixed health reporter (443 egress)\n",
}

UNIT_HEALTH: Final = """[Unit]
Description=SPP fixed-schema advisory health push
Requires=spp-egress.service
After=spp-egress.service network.target systemd-tmpfiles-setup.service
[Service]
User=spp-health
Group=spp-health
NoNewPrivileges=yes
CapabilityBoundingSet=
Slice=sppgateway.slice
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 /opt/conf-proc/spp_health_push.py
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
"""


def unit_sglang(stage: str) -> str:
    if stage in PROD_STAGES:
        unit = UNIT_SGLANG.replace("[Service]\n", "[Service]\nEnvironment=PYTHONNOUSERSITE=1\n", 1)
        return _require(unit, "spp-egress.service spp-gpu-bringup.service", "sppcontent.slice")
    return UNIT_SGLANG


def _replace_once(text: str, before: str, after: str, *, label: str) -> str:
    if text.count(before) != 1:
        raise ValueError(f"{label} replacement anchor missing or ambiguous: {before!r}")
    return text.replace(before, after, 1)


def unit_asr(stage: str, *, speech_v2_config: str | None = None) -> str:
    unit = UNIT_ASR
    if speech_v2_config is not None:
        unit = _replace_once(
            unit,
            "/opt/conf-proc/asr_shim.py ",
            "/opt/conf-proc/asr_shim_v2.py ",
            label="unit_asr script",
        )
        unit = _replace_once(
            unit,
            f"--model-sha256 {PARAKEET_SHA}\n",
            f"--model-sha256 {PARAKEET_SHA} --v2-profiles-config {speech_v2_config}\n",
            label="unit_asr flags",
        )
    if stage in PROD_STAGES:
        unit = unit.replace("[Service]\n", "[Service]\nEnvironment=PYTHONNOUSERSITE=1\n", 1)
        return _require(unit, "spp-egress.service spp-gpu-bringup.service", "sppcontent.slice")
    return unit


def unit_gateway(
    stage: str,
    *,
    enable_audio_v2: bool = False,
    audio_v2_max_window_ms: int | None = None,
) -> str:
    if type(enable_audio_v2) is not bool:
        raise ValueError("enable_audio_v2 must be a boolean")
    if audio_v2_max_window_ms is not None:
        if not enable_audio_v2:
            raise ValueError("audio_v2_max_window_ms requires enable_audio_v2")
        if type(audio_v2_max_window_ms) is not int or not (1 <= audio_v2_max_window_ms <= 30000):
            raise ValueError("audio_v2_max_window_ms must be an integer in 1..=30000")
    unit = UNIT_GATEWAY
    if enable_audio_v2:
        unit = _replace_once(
            unit,
            "/opt/conf-proc/ratls_gateway.py ",
            "/opt/conf-proc/ratls_gateway_v2.py ",
            label="unit_gateway script",
        )
        v2_flags = "--status-proofs --enable-audio-v2"
        if audio_v2_max_window_ms is not None:
            v2_flags += f" --audio-v2-max-window-ms {audio_v2_max_window_ms}"
        unit = _replace_once(
            unit,
            "--status-proofs\n",
            f"{v2_flags}\n",
            label="unit_gateway flags",
        )
    if stage not in PROD_STAGES:
        return unit
    unit = unit.replace("--collector-command /opt/conf-proc/run-collector.sh",
                        "--collector-command /opt/spp/run-collector.sh")
    # PCR 11 carries systemd-pcrphase's boot-phase words, so the phase a quote is taken in is part
    # of what the owner pins. The gateway (the only thing that quotes) starts after the last
    # boot-time phase, "ready", is measured: every quote sees sysinit:ready.
    unit = unit.replace("After=network.target\n", "After=network.target systemd-pcrphase.service\n", 1)
    return _require(unit, "spp-egress.service", "sppgateway.slice")


def offline(argv: list[str]) -> list[str]:
    # Every build step after input verification runs with no network: its own empty network
    # namespace, same filesystem. bwrap does this unprivileged where `unshare --net` cannot
    # (Ubuntu 24.04 restricts unprivileged user namespaces).
    return ["bwrap", "--bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--unshare-net", "--die-with-parent", "--", *argv]


def require_clean_repo(repo: Path) -> str:
    res_head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True
    )
    if res_head.returncode != 0:
        raise SystemExit(f"git rev-parse HEAD failed on {repo}")
    head_sha = res_head.stdout.decode("utf-8").strip()
    res_status = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True
    )
    if res_status.returncode != 0:
        raise SystemExit(f"git status --porcelain failed on {repo}")
    status_output = res_status.stdout.decode("utf-8").strip()
    if status_output:
        raise SystemExit(f"git working tree at {repo} is dirty:\n{status_output}")
    return head_sha


def required_inputs(stage: str) -> list[str]:
    required_ids = [
        "KERNEL_BZIMAGE",
        "MODULE_DIR",
        "STUB",
        "UKIFY",
        "PEFILE_DEB",
        "MTOOLS_ROOT",
    ]
    if stage in ("1b", "2h", *PROD_STAGES):
        required_ids.extend(
            [
                "SGLANG_ROOTFS",
                "ASR_OS_ROOT",
                "ASR_SITE",
                "QWEN",
                "PARAKEET",
                "DRIVER_DEBS",
                "PYDEPS",
            ]
        )
    if stage in ("2h", *PROD_STAGES):
        required_ids.extend(["A24_PKG", "STOCK_MODULES_DEB", "NV_MODULES_DEB", "NV_FIRMWARE_DEB"])
    if stage == "2h":
        required_ids.extend(["CUDA_PROBE", "H100_NVML", "H100_REPORT"])
    if stage in PROD_STAGES:
        required_ids.extend(["NFT_PKG", "COLLECTOR_SITE"])
    return required_ids


def verify_inputs(
    manifest_data: dict, stage: str, workspace: Path
) -> dict[str, Path]:
    inputs = manifest_data.get("inputs")
    if not isinstance(inputs, dict):
        raise SystemExit("manifest missing 'inputs' object")

    required_ids = required_inputs(stage)
    paths: dict[str, Path] = {}
    for input_id in required_ids:
        if input_id not in inputs:
            raise SystemExit(f"manifest missing required input {input_id!r}")
        entry = inputs[input_id]
        if not isinstance(entry, dict):
            raise SystemExit(f"input {input_id!r} is not an object")

        expected_sha = entry.get("sha256")
        if not expected_sha or not isinstance(expected_sha, str):
            raise SystemExit(f"input {input_id!r} has null or empty sha256")

        rel_path = entry.get("path")
        if not rel_path or not isinstance(rel_path, str):
            raise SystemExit(f"input {input_id!r} missing path")

        target_path = workspace / rel_path
        if not target_path.exists():
            raise SystemExit(f"input {input_id!r} path {target_path} does not exist")

        if target_path.is_dir() and "files" not in entry:
            # Compact entry: only the tree digest is pinned. Recompute the file list the way the
            # manifest was populated and compare digests (full lists ship beside the manifest).
            from populate_manifest import tree_digest, tree_entries

            got = tree_digest(tree_entries(target_path))
            if got != expected_sha:
                raise SystemExit(f"directory {input_id!r} sha256 mismatch: expected {expected_sha}, got {got}")
        elif "files" in entry:
            # Directory entry
            expected_files = entry.get("files")
            if not isinstance(expected_files, list):
                raise SystemExit(f"directory input {input_id!r} has null or non-list files")

            # Collect on-disk regular files and symlinks; a symlink entry pins its target.
            on_disk_map: dict[str, Path] = {}
            for p in target_path.rglob("*"):
                if p.is_symlink() or p.is_file():
                    rel_p = p.relative_to(target_path).as_posix()
                    on_disk_map[rel_p] = p

            manifest_file_map: dict[str, dict[str, object]] = {}
            for f_item in expected_files:
                if not isinstance(f_item, dict) or "path" not in f_item:
                    raise SystemExit(f"directory input {input_id!r} contains invalid file entry")
                fpath = str(f_item["path"])
                if fpath in manifest_file_map:
                    raise SystemExit(f"directory input {input_id!r} duplicate file path: {fpath}")
                manifest_file_map[fpath] = f_item

            on_disk_paths = set(on_disk_map.keys())
            manifest_paths = set(manifest_file_map.keys())

            missing_on_disk = manifest_paths - on_disk_paths
            if missing_on_disk:
                raise SystemExit(f"missing file on disk: {sorted(missing_on_disk)[0]}")

            extra_on_disk = on_disk_paths - manifest_paths
            if extra_on_disk:
                raise SystemExit(f"unlisted file on disk: {sorted(extra_on_disk)[0]}")

            total_size = 0
            for fpath in sorted(manifest_paths):
                f_item = manifest_file_map[fpath]
                f_disk_path = on_disk_map[fpath]
                if f_disk_path.is_symlink() or "symlink" in f_item:
                    target = os.readlink(f_disk_path) if f_disk_path.is_symlink() else None
                    if target is None or f_item.get("symlink") != target:
                        raise SystemExit(f"symlink mismatch for {fpath}: expected {f_item.get('symlink')!r}, got {target!r}")
                    continue
                disk_size = f_disk_path.stat().st_size
                exp_file_size = f_item.get("size_bytes")
                if not isinstance(exp_file_size, int) or exp_file_size != disk_size:
                    raise SystemExit(f"file size mismatch for {fpath}: expected {exp_file_size}, got {disk_size}")
                total_size += disk_size

                exp_file_sha = f_item.get("sha256")
                disk_sha = spp_disk.sha256_file(f_disk_path)
                if not exp_file_sha or exp_file_sha != disk_sha:
                    raise SystemExit(f"file sha256 mismatch for {fpath}: expected {exp_file_sha}, got {disk_sha}")

            exp_dir_size = entry.get("size_bytes")
            if not isinstance(exp_dir_size, int) or exp_dir_size != total_size:
                raise SystemExit(f"directory {input_id!r} size mismatch: expected {exp_dir_size}, got {total_size}")

            sorted_files = sorted(expected_files, key=lambda item: str(item.get("path", "")))
            dir_sha = spp_disk.sha256_bytes(
                json.dumps(sorted_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            if dir_sha != expected_sha:
                raise SystemExit(f"directory {input_id!r} sha256 mismatch: expected {expected_sha}, got {dir_sha}")
        else:
            # File entry
            actual_size = target_path.stat().st_size
            exp_file_size = entry.get("size_bytes")
            if not isinstance(exp_file_size, int) or exp_file_size != actual_size:
                raise SystemExit(f"file {input_id!r} size mismatch: expected {exp_file_size}, got {actual_size}")

            actual_sha = spp_disk.sha256_file(target_path)
            if actual_sha != expected_sha:
                raise SystemExit(f"file {input_id!r} sha256 mismatch: expected {expected_sha}, got {actual_sha}")

        paths[input_id] = target_path

    return paths


def write_historical_report(tree: Path) -> None:
    unit_dst = tree / "etc/systemd/system/spp-r1-report.service"
    unit_dst.parent.mkdir(parents=True, exist_ok=True)
    unit_dst.write_text(UNIT_REPORT)
    report_sh = tree / "opt/spp/r1-report.sh"
    report_sh.parent.mkdir(parents=True, exist_ok=True)
    report_sh.write_text(REPORT_SH)
    report_sh.chmod(0o755)
    wants = tree / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    symlink = wants / "spp-r1-report.service"
    if not symlink.exists():
        symlink.symlink_to("/etc/systemd/system/spp-r1-report.service")



def install_prod_hardening(tree: Path, nft_pkg: Path) -> None:
    # Build-time checks
    for p in tree.rglob("*"):
        if p.name == "systemd-coredump":
            raise SystemExit(f"prohibited coredump binary found: {p}")
        if p.name == "kdump" or p.name.startswith(("kdump-", "kdump.", "kdumpctl")):
            raise SystemExit(f"prohibited kdump file found: {p}")
        if p.name == "swapfile" and p.is_file():
            raise SystemExit(f"prohibited swapfile found: {p}")
        if p.name == "fstab" and p.is_file():
            content = p.read_text(encoding="utf-8", errors="ignore")
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] == "swap":
                        raise SystemExit(f"prohibited swap fstab entry found in {p}: {line}")

    for rel in ("usr/sbin/nft",):
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.unlink(missing_ok=True)
        shutil.copy2(nft_pkg / rel, dst)
    lib_src = nft_pkg / "usr/lib/x86_64-linux-gnu"
    for lib in sorted(lib_src.iterdir()):
        dst = tree / "usr/lib/x86_64-linux-gnu" / lib.name
        if lib.is_symlink():
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            dst.symlink_to(lib.readlink())
        else:
            dst.unlink(missing_ok=True)
            shutil.copy2(lib, dst)
    spp_disk.run(["/sbin/ldconfig", "-r", str(tree)], cwd=tree)
    (tree / "var/cache/ldconfig/aux-cache").unlink(missing_ok=True)

    nft_file = tree / "etc/nftables.d/spp-egress.nft"
    nft_file.parent.mkdir(parents=True, exist_ok=True)
    nft_file.write_text(NFT_RULESET)

    (tree / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
    for name, text in SLICE_UNITS.items():
        (tree / "etc/systemd/system" / name).write_text(text)

    egress_unit = tree / "etc/systemd/system/spp-egress.service"
    egress_unit.parent.mkdir(parents=True, exist_ok=True)
    egress_unit.write_text(UNIT_EGRESS)

    wants = tree / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    symlink = wants / "spp-egress.service"
    if not symlink.exists():
        symlink.symlink_to("/etc/systemd/system/spp-egress.service")

    journal_conf = tree / "etc/systemd/journald.conf.d/spp.conf"
    journal_conf.parent.mkdir(parents=True, exist_ok=True)
    journal_conf.write_text(JOURNALD_DROPIN)

    journal_dir = tree / "var/log/journal"
    if journal_dir.exists():
        if journal_dir.is_dir() and not journal_dir.is_symlink():
            shutil.rmtree(journal_dir)
        else:
            journal_dir.unlink()

    network = tree / "etc/systemd/network/10-spp-azure.network"
    network.parent.mkdir(parents=True, exist_ok=True)
    network.write_text(NETWORKD_CONF)
    link = tree / "etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
    link.unlink(missing_ok=True)
    link.symlink_to("/usr/lib/systemd/system/systemd-networkd.service")
    resolv = tree / "etc/resolv.conf"
    resolv.unlink(missing_ok=True)  # hard-linked to the input; replace, never write through
    resolv.write_text(RESOLV_CONF)

    sysctl_conf = tree / "etc/sysctl.d/spp.conf"
    sysctl_conf.parent.mkdir(parents=True, exist_ok=True)
    sysctl_conf.write_text(SYSCTL_DROPIN)



def build_cmdline(
    work: Path,
    root_partuuid: str,
    verity_partuuid: str,
    binding_partuuid: str,
    root_hash: str,
    *,
    stage: str,
) -> Path:
    _ = binding_partuuid
    cmdline_file = work / "cmdline.txt"
    cmdline = (
        "ro rdinit=/spp-diag-handoff root=/dev/mapper/spp-diag-root rootfstype=squashfs "
        "ip=off " + ("systemd.gpt_auto=0 systemd.swap=0 lockdown=integrity " if stage in PROD_STAGES else "console=ttyS0 ")
        + f"spp_diag.root_data=PARTUUID={root_partuuid} "
        f"spp_diag.root_hash=PARTUUID={verity_partuuid} "
        f"spp_diag.roothash={root_hash}"
    )
    spp_disk.write_bytes(cmdline_file, cmdline.encode("ascii"), 0o644)
    return cmdline_file


def build_disk_r1(
    work: Path,
    diagnostic: Path,
    rootfs: Path,
    verity: Path,
    binding: bytes,
    partuuids: dict[str, str],
    disk_guid: str,
    *,
    mtools_root: Path,
    run_id: str,
    build_epoch: int = BUILD_EPOCH,
    command_prefix: list[str] | tuple[str, ...] = (),
    expected_gpt: bytes | None = None,
) -> tuple[Path, dict[str, object]]:
    mib = 1024 * 1024
    gib = 1024 * 1024 * 1024
    sizes = {
        "esp": max(64 * mib, spp_disk.align(diagnostic.stat().st_size + 8 * mib, mib)),
        "root": spp_disk.align(rootfs.stat().st_size, mib),
        "verity": spp_disk.align(verity.stat().st_size, mib),
        "binding": mib,
    }
    starts: dict[str, int] = {}
    cursor = mib
    for name in ("esp", "root", "verity", "binding"):
        starts[name] = cursor
        cursor += sizes[name]

    if expected_gpt is not None:
        if diagnostic.stat().st_size > spp_layout.UKI_PAYLOAD_MAX:
            raise ValueError("production UKI exceeds fixed ESP payload budget")
        sizes, starts = spp_layout.geometry(rootfs.stat().st_size, verity.stat().st_size)
        cursor = starts["binding"] + sizes["binding"]

    virtual_size = max(gib, spp_disk.align(cursor + 8 * mib, gib))
    raw = work / "diagnostic.raw"
    with raw.open("xb") as handle:
        handle.truncate(virtual_size)

    command = ["/usr/sbin/sgdisk", "--clear", f"--disk-guid={disk_guid}"]
    typecodes = {"esp": "ef00", "root": "8300", "verity": "8300", "binding": "8300"}
    labels = {
        "esp": "SPP-ESP",
        "root": "SPP-ROOT",
        "verity": "SPP-VERITY",
        "binding": "SPP-BINDING",
    }
    for index, name in enumerate(("esp", "root", "verity", "binding"), start=1):
        start_lba = starts[name] // 512
        end_lba = (starts[name] + sizes[name]) // 512 - 1
        command.extend(
            [
                f"--new={index}:{start_lba}:{end_lba}",
                f"--typecode={index}:{typecodes[name]}",
                f"--partition-guid={index}:{partuuids[name]}",
                f"--change-name={index}:{labels[name]}",
            ]
        )
    command.append(str(raw))
    spp_disk.run(command, cwd=work, command_prefix=command_prefix)
    if expected_gpt is not None:
        with raw.open("rb") as disk:
            disk.seek(2 * 512)
            primary = disk.read(16384)
            disk.seek(virtual_size - 512 - 16384)
            backup = disk.read(16384)
        if len(expected_gpt) != 16384 or primary != expected_gpt or backup != expected_gpt:
            raise ValueError("constructed GPT does not match measured partition entries")
    verify = spp_disk.run(
        ["/usr/sbin/sgdisk", "--verify", "--print", str(raw)],
        cwd=work,
        command_prefix=command_prefix,
    )
    (work / "generated").mkdir(exist_ok=True)
    (work / "generated/sgdisk-verify.txt").write_bytes(verify.stdout + verify.stderr)

    fat = work / "esp.fat"
    with fat.open("xb") as handle:
        handle.truncate(sizes["esp"])
    env = spp_disk.mtools_env(mtools_root, build_epoch)
    spp_disk.run(
        [str(mtools_root / "mformat"), "-i", str(fat), "-F", "-N", spp_disk.FAT_VOLUME_SERIAL, "-v", "SPPR1", "::"],
        cwd=work,
        env=env,
        command_prefix=command_prefix,
    )
    spp_disk.run(
        [str(mtools_root / "mmd"), "-i", str(fat), "::/EFI", "::/EFI/BOOT"],
        cwd=work,
        env=env,
        command_prefix=command_prefix,
    )
    spp_disk.run(
        [
            str(mtools_root / "mcopy"),
            "-i",
            str(fat),
            str(diagnostic),
            "::/EFI/BOOT/BOOTX64.EFI",
        ],
        cwd=work,
        env=env,
        command_prefix=command_prefix,
    )

    with raw.open("r+b") as handle:
        for name, source in (("esp", fat), ("root", rootfs), ("verity", verity)):
            handle.seek(starts[name])
            with source.open("rb") as input_handle:
                shutil.copyfileobj(input_handle, handle, 1024 * 1024)
        handle.seek(starts["binding"])
        handle.write(binding)
        handle.flush()
        os.fsync(handle.fileno())

    footer = spp_disk.vhd_footer(virtual_size, build_epoch=build_epoch, run_id=run_id)
    vhd = work / "diagnostic.vhd"
    with raw.open("rb") as source, vhd.open("xb") as destination:
        shutil.copyfileobj(source, destination, 1024 * 1024)
        destination.write(footer)
        destination.flush()
        os.fsync(destination.fileno())
    vhd.chmod(0o444)

    layout = {
        "virtual_size_bytes": virtual_size,
        "vhd_size_bytes": vhd.stat().st_size,
        "footer_sha256": spp_disk.sha256_bytes(footer),
        "disk_guid": disk_guid,
        "partitions": {
            name: {
                "offset": starts[name],
                "size_bytes": sizes[name],
                "partuuid": partuuids[name],
            }
            for name in ("esp", "root", "verity", "binding")
        },
    }
    return vhd, layout


def build_squashfs_1b(
    work: Path,
    tree: Path,
    *,
    build_epoch: int = BUILD_EPOCH,
    resume: bool = False,
    command_prefix: list[str] | tuple[str, ...] = (),
) -> Path:
    rootfs = work / "rootfs.img"
    if resume and rootfs.exists():
        return rootfs
    spp_disk.run(
        [
            "/usr/bin/mksquashfs",
            str(tree),
            str(rootfs),
            "-noappend",
            "-reproducible",
            "-all-root",
            "-no-xattrs",
            "-no-exports",
            "-no-progress",
            "-comp",
            "zstd",
            "-b",
            "1M",
            "-mkfs-time",
            str(build_epoch),
            "-all-time",
            str(build_epoch),
            "-root-mode",
            "0755",
        ],
        cwd=work,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"},
        command_prefix=command_prefix,
    )
    if rootfs.stat().st_size % 4096:
        with rootfs.open("ab") as handle:
            handle.write(b"\0" * (-rootfs.stat().st_size % 4096))
    rootfs.chmod(0o444)
    return rootfs


def _inventory_files(tree: Path) -> set[str]:
    files = set()
    for p in tree.rglob("*"):
        if p.is_file() and not p.is_symlink():
            files.add(p.relative_to(tree).as_posix())
    return files


# Runtime files from this repository. The image also binds the source commit in
# /etc/spp/build-id, so even a documentation-only commit changes the root hash.
RUNTIME_SOURCE: Final = ("LICENSE", "allowance.py", "asr_shim.py", "channel_lease.py", "lockdown_check.py", "boot_evidence.py", "ratls_collector.py", "ratls_contract.py", "fleet_usage.py",
                         "spp_health_push.py", "health-push-contract.json",
                         "ratls_gateway.py", "ratls_status_proofs.py", "status-proofs-contract.json",
                         "status-collateral/", "roots/amd/", "strict_wav.py", "usage_tally.py", "verifier.py")
SPEECH_V2_RUNTIME_SOURCE: Final = ("speech_v2_wire.py", "asr_shim_v2.py")


def _resolve_workspace_input(workspace: Path, rel_path: object) -> Path:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise SystemExit("speech-v2 manifest path must be a non-empty relative path")
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise SystemExit(f"speech-v2 manifest path escapes workspace: {rel_path!r}")
    ws_resolved = workspace.resolve()
    current = ws_resolved
    for part in rel.parts:
        current = current / part
        if not current.exists() and not current.is_symlink():
            raise SystemExit(f"speech-v2 manifest input missing: {rel_path!r}")
        if current.is_symlink():
            raise SystemExit(f"speech-v2 manifest input contains symlink component: {rel_path!r}")
    resolved = current.resolve()
    try:
        resolved.relative_to(ws_resolved)
    except ValueError as exc:
        raise SystemExit(f"speech-v2 manifest path escapes workspace: {rel_path!r}") from exc
    if not resolved.is_file():
        raise SystemExit(f"speech-v2 manifest input is not a regular file: {rel_path!r}")
    return resolved


def _assert_no_symlink_tree_path(tree: Path, rel_path: str) -> None:
    current = tree
    for part in Path(rel_path).parts:
        current = current / part
        if current.is_symlink():
            raise SystemExit(f"speech-v2 target path contains symlink component: {rel_path!r}")


def compute_build_id(
    head_rev: str,
    stage: str,
    speech_v2_meta: dict[str, object] | None = None,
) -> str:
    """Compute the deterministic /etc/spp/build-id digest."""
    build_id_input = head_rev + "\0" + stage
    if speech_v2_meta:
        manifest_sha = speech_v2_meta.get("speech_v2_manifest_sha256")
        if not isinstance(manifest_sha, str) or len(manifest_sha) != 64:
            raise ValueError("speech_v2_meta missing speech_v2_manifest_sha256")
        gw_patch = speech_v2_meta.get("speech_v2_gateway_patch")
        if not isinstance(gw_patch, dict):
            raise ValueError("speech_v2_meta missing speech_v2_gateway_patch")
        gw_output_sha = gw_patch.get("output_sha256")
        if not isinstance(gw_output_sha, str) or len(gw_output_sha) != 64:
            raise ValueError("speech_v2_gateway_patch missing output_sha256")
        build_id_input += "\0" + manifest_sha + "\0" + gw_output_sha
    return hashlib.sha256(build_id_input.encode("ascii")).hexdigest()


@dataclasses.dataclass(frozen=True)
class VerifiedSpeechV2Manifest:
    manifest_sha: str
    pool_size: int
    num_threads: int
    max_queue: int
    startup_timeout_s: float
    request_timeout_s: float
    shutdown_timeout_s: float
    worker_version: str
    worker_binary: tuple[str, Path, int, str]
    ort_library: tuple[str, Path, int, str]
    verified_notices: tuple[tuple[str, Path, int, str], ...]
    verified_profiles: tuple[
        tuple[str, dict[str, object], list[tuple[str, Path]], tuple[str, Path, int, str], list[dict[str, object]]],
        ...,
    ]
    max_window_ms: int


def load_and_verify_speech_v2_manifest(
    manifest_path: Path,
    workspace: Path,
) -> VerifiedSpeechV2Manifest:
    """Read and cryptographically verify a pinned speech-v2 manifest once without mutating tree."""
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    import speech_v2_wire

    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise SystemExit(f"speech-v2 manifest {manifest_path} is missing or a symlink")
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha = spp_disk.sha256_bytes(manifest_bytes)
    try:
        doc = speech_v2_wire.loads_strict_json(manifest_bytes)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SystemExit(f"speech-v2 manifest JSON invalid: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != "sol-spp-speech-v2-manifest/v1":
        raise SystemExit("speech-v2 manifest schema mismatch")
    if doc.get("status") == "template_replace_all_placeholders_before_build":
        raise SystemExit("speech-v2 manifest is still an unpopulated template")

    runtime = doc.get("runtime", {})
    if not isinstance(runtime, dict):
        raise SystemExit("speech-v2 manifest runtime must be an object")
    try:
        pool_size = speech_v2_wire._parse_bounded_int(runtime.get("pool_size", 1), "pool_size", 1, 4)
        num_threads = speech_v2_wire._parse_bounded_int(runtime.get("num_threads", 4), "num_threads", 1, 16)
        max_queue = speech_v2_wire._parse_bounded_int(runtime.get("max_queue", 4), "max_queue", 1, 32)
        startup_timeout_s = speech_v2_wire._parse_bounded_float(
            runtime.get("startup_timeout_s", 30.0), "startup_timeout_s", 0.5, 300.0
        )
        request_timeout_s = speech_v2_wire._parse_bounded_float(
            runtime.get("request_timeout_s", 30.0), "request_timeout_s", 0.1, 120.0
        )
        shutdown_timeout_s = speech_v2_wire._parse_bounded_float(
            runtime.get("shutdown_timeout_s", 5.0), "shutdown_timeout_s", 0.1, 30.0
        )
    except ValueError as exc:
        raise SystemExit(f"speech-v2 manifest runtime invalid: {exc}") from exc

    worker = doc.get("worker")
    if not isinstance(worker, dict):
        raise SystemExit("speech-v2 manifest missing worker object")
    worker_version = worker.get("version")
    if not isinstance(worker_version, str) or not worker_version or "REPLACE_" in worker_version:
        raise SystemExit("speech-v2 manifest missing worker version")

    def _verify_file_entry(entry: object, label: str) -> tuple[str, Path, int, str]:
        if not isinstance(entry, dict):
            raise SystemExit(f"speech-v2 {label} must be an object")
        fname = entry.get("filename")
        if not speech_v2_wire.is_safe_plain_name(fname):
            raise SystemExit(f"speech-v2 {label} invalid filename: {fname!r}")
        size_bytes = entry.get("size_bytes")
        sha_hex = entry.get("sha256")
        if not speech_v2_wire.is_strict_int(size_bytes) or size_bytes < 1:
            raise SystemExit(f"speech-v2 {label} invalid size_bytes")
        if not isinstance(sha_hex, str) or not speech_v2_wire.HEX64_RE.match(sha_hex):
            raise SystemExit(f"speech-v2 {label} invalid sha256")
        src = _resolve_workspace_input(workspace, entry.get("path"))
        actual_size = src.stat().st_size
        if actual_size != size_bytes:
            raise SystemExit(f"speech-v2 {label} size mismatch: expected {size_bytes}, got {actual_size}")
        actual_sha = spp_disk.sha256_file(src)
        if actual_sha != sha_hex:
            raise SystemExit(f"speech-v2 {label} sha256 mismatch: expected {sha_hex}, got {actual_sha}")
        return fname, src, size_bytes, sha_hex

    seen_worker_names: set[str] = set()
    w_name, w_src, w_size, w_sha = _verify_file_entry(worker.get("binary"), "worker.binary")
    o_name, o_src, o_size, o_sha = _verify_file_entry(worker.get("ort_library"), "worker.ort_library")
    if w_name.lower() == o_name.lower():
        raise SystemExit("speech-v2 worker binary and ORT library filename collision")
    seen_worker_names.update({w_name.lower(), o_name.lower()})

    notices = worker.get("notices")
    if not isinstance(notices, list) or not notices:
        raise SystemExit("speech-v2 worker.notices must be a non-empty list")
    verified_notices: list[tuple[str, Path, int, str]] = []
    for idx, notice_entry in enumerate(notices):
        entry = _verify_file_entry(notice_entry, f"worker.notices[{idx}]")
        n_name = entry[0]
        if n_name.lower() in seen_worker_names:
            raise SystemExit(f"speech-v2 worker filename collision: {n_name!r}")
        seen_worker_names.add(n_name.lower())
        verified_notices.append(entry)

    profiles_raw = doc.get("profiles")
    if not isinstance(profiles_raw, dict) or not profiles_raw:
        raise SystemExit("speech-v2 manifest profiles must be a non-empty object")

    verified_profiles: list[
        tuple[str, dict[str, object], list[tuple[str, Path]], tuple[str, Path, int, str], list[dict[str, object]]]
    ] = []
    max_window_ms = 0
    for profile_id, p_entry in sorted(profiles_raw.items()):
        if not speech_v2_wire.is_safe_plain_name(profile_id):
            raise SystemExit(f"speech-v2 invalid profile_id: {profile_id!r}")
        if not isinstance(p_entry, dict):
            raise SystemExit(f"speech-v2 profile {profile_id!r} must be an object")
        if p_entry.get("enabled") is not True:
            raise SystemExit(f"speech-v2 disabled profile prohibited in manifest: {profile_id!r}")
        adapter = p_entry.get("adapter")
        try:
            adapter_spec = speech_v2_wire.adapter_role_spec(adapter)
        except ValueError as exc:
            raise SystemExit(f"speech-v2 unsupported adapter for {profile_id!r}: {exc}") from exc
        assert isinstance(adapter, str)
        precision = p_entry.get("precision")
        if precision not in speech_v2_wire.ALLOWED_PRECISIONS:
            raise SystemExit(f"speech-v2 unsupported precision for {profile_id!r}")
        try:
            sample_rate = speech_v2_wire._parse_bounded_int(
                p_entry.get("sample_rate"), "sample_rate", 16000, 16000
            )
            max_window_samples = speech_v2_wire._parse_bounded_int(
                p_entry.get("max_window_samples"),
                "max_window_samples",
                1,
                adapter_spec.max_window_samples,
            )
            expected_vocab_size = p_entry.get("expected_vocab_size")
            if expected_vocab_size is not None:
                expected_vocab_size = speech_v2_wire._parse_bounded_int(
                    expected_vocab_size, "expected_vocab_size", 1, 10_000_000
                )
            expected_subsampling_factor = p_entry.get("expected_subsampling_factor")
            if expected_subsampling_factor is not None:
                expected_subsampling_factor = speech_v2_wire._parse_bounded_int(
                    expected_subsampling_factor, "expected_subsampling_factor", 1, 1024
                )
        except ValueError as exc:
            raise SystemExit(f"speech-v2 profile {profile_id!r} invalid bounds: {exc}") from exc
        members_raw = p_entry.get("members")
        if not isinstance(members_raw, list):
            raise SystemExit(f"speech-v2 profile {profile_id!r} members must be a list")

        member_roles: list[object] = []
        for idx, member_entry in enumerate(members_raw):
            if not isinstance(member_entry, dict):
                raise SystemExit(f"speech-v2 profile {profile_id!r} member[{idx}] invalid")
            member_roles.append(member_entry.get("role"))
        try:
            speech_v2_wire.validate_adapter_member_roles(adapter, member_roles)
        except ValueError as exc:
            raise SystemExit(f"speech-v2 profile {profile_id!r} invalid member roles: {exc}") from exc

        seen_names: set[str] = set()
        runtime_members: list[dict[str, object]] = []
        member_copies: list[tuple[str, Path]] = []
        for idx, member_entry in enumerate(members_raw):
            role = member_entry["role"]
            m_name, m_src, m_size, m_sha = _verify_file_entry(
                member_entry, f"profiles.{profile_id}.members[{idx}]"
            )
            if m_name.lower() in seen_names:
                raise SystemExit(f"speech-v2 profile {profile_id!r} duplicate filename {m_name!r}")
            seen_names.add(m_name.lower())
            member_copies.append((m_name, m_src))
            runtime_members.append(
                {
                    "role": role,
                    "filename": m_name,
                    "size_bytes": m_size,
                    "sha256": m_sha,
                }
            )

        notice = _verify_file_entry(
            p_entry.get("notice"), f"profiles.{profile_id}.notice"
        )
        if notice[0].lower() in seen_names:
            raise SystemExit(f"speech-v2 profile {profile_id!r} notice filename collision")

        profile_window_ms = speech_v2_wire.duration_ms_ceil(max_window_samples, sample_rate)
        if profile_window_ms > max_window_ms:
            max_window_ms = profile_window_ms

        runtime_prof: dict[str, object] = {
            "enabled": True,
            "adapter": adapter,
            "precision": precision,
            "generation_dir": f"/opt/spp/models/speech-v2/{profile_id}",
            "sample_rate": sample_rate,
            "max_window_samples": max_window_samples,
            "members": runtime_members,
        }
        if expected_vocab_size is not None:
            runtime_prof["expected_vocab_size"] = expected_vocab_size
        if expected_subsampling_factor is not None:
            runtime_prof["expected_subsampling_factor"] = expected_subsampling_factor
        verified_profiles.append(
            (profile_id, runtime_prof, member_copies, notice, runtime_members)
        )

    return VerifiedSpeechV2Manifest(
        manifest_sha=manifest_sha,
        pool_size=pool_size,
        num_threads=num_threads,
        max_queue=max_queue,
        startup_timeout_s=startup_timeout_s,
        request_timeout_s=request_timeout_s,
        shutdown_timeout_s=shutdown_timeout_s,
        worker_version=worker_version,
        worker_binary=(w_name, w_src, w_size, w_sha),
        ort_library=(o_name, o_src, o_size, o_sha),
        verified_notices=tuple(verified_notices),
        verified_profiles=tuple(verified_profiles),
        max_window_ms=max_window_ms,
    )


def _stage_speech_notice(directory: Path, notice: tuple[str, Path, int, str]) -> None:
    name, source, size, sha256 = notice
    destination = directory / name
    shutil.copyfile(source, destination)
    if destination.stat().st_size != size or spp_disk.sha256_file(destination) != sha256:
        raise SystemExit(f"staged speech-v2 notice differs from manifest: {name}")
    destination.chmod(0o444)


def stage_verified_speech_v2(
    tree: Path,
    verified: VerifiedSpeechV2Manifest,
    *,
    repo: Path | None = None,
) -> tuple[str, list[dict[str, object]], dict[str, object]]:
    """Stage an already-verified speech-v2 manifest into the read-only rootfs."""
    resolved_repo = REPO if repo is None else repo
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    import speech_v2_gateway_patch

    for rel_dir in ("opt/conf-proc", "opt/spp/speech-worker", "opt/spp/models/speech-v2", "etc/spp"):
        _assert_no_symlink_tree_path(tree, rel_dir)

    head_rev = require_clean_repo(resolved_repo)
    try:
        patched_gw_bytes, gw_patch_record = speech_v2_gateway_patch.prepare_gateway_v2(tree, resolved_repo)
    except ValueError as exc:
        raise SystemExit(
            f"speech-v2 gateway patch failed (review and rebase appliance/speech_v2_gateway_patch.py): {exc}"
        ) from exc

    # Phase 2: All inputs verified; stage files into tree.
    origins: list[dict[str, object]] = []
    w_name, w_src, w_size, w_sha = verified.worker_binary
    o_name, o_src, o_size, o_sha = verified.ort_library

    # 1. Opt-in speech v2 runtime python modules (speech_v2_wire.py, asr_shim_v2.py)
    conf_proc_dir = tree / "opt/conf-proc"
    conf_proc_dir.mkdir(parents=True, exist_ok=True)
    before_v2_py = _inventory_files(tree)
    copy_tracked_source(resolved_repo, conf_proc_dir, SPEECH_V2_RUNTIME_SOURCE)
    for rel in SPEECH_V2_RUNTIME_SOURCE:
        if not (conf_proc_dir / rel).is_file():
            raise SystemExit(f"speech-v2 tracked runtime file missing after copy: {rel}")
    origins.append(
        {
            "kind": "git",
            "name": "conf-proc-speech-v2",
            "version": head_rev[:12],
            "sha256": verified.manifest_sha,
            "revision": head_rev,
            "files": sorted(_inventory_files(tree) - before_v2_py),
        }
    )

    # 1b. Preimage-checked derived speech v2 gateway entrypoint (/opt/conf-proc/ratls_gateway_v2.py)
    before_gw_v2 = _inventory_files(tree)
    speech_v2_gateway_patch.write_gateway_v2(tree, patched_gw_bytes)
    origins.append(
        {
            "kind": "recipe",
            "name": "speech-v2-gateway-patch",
            "version": "1",
            "sha256": gw_patch_record["output_sha256"],
            "input_sha256": gw_patch_record["input_sha256"],
            "revision": head_rev,
            "files": sorted(_inventory_files(tree) - before_gw_v2),
        }
    )

    # 2. Worker executable, private ORT library, and notices in /opt/spp/speech-worker/
    worker_dir = tree / "opt/spp/speech-worker"
    worker_dir.mkdir(parents=True, exist_ok=True)
    worker_dir.chmod(0o755)
    before_worker = _inventory_files(tree)
    shutil.copyfile(w_src, worker_dir / w_name)
    (worker_dir / w_name).chmod(0o555)
    shutil.copyfile(o_src, worker_dir / o_name)
    (worker_dir / o_name).chmod(0o444)
    for notice in verified.verified_notices:
        _stage_speech_notice(worker_dir, notice)
    origins.append(
        {
            "kind": "tree",
            "name": "speech-v2-worker",
            "version": verified.worker_version,
            "sha256": w_sha,
            "revision": "",
            "files": sorted(_inventory_files(tree) - before_worker),
        }
    )

    # 3. Enabled speech v2 profiles in /opt/spp/models/speech-v2/<profile_id>/
    runtime_profiles: dict[str, object] = {}
    models_root = tree / "opt/spp/models/speech-v2"
    models_root.mkdir(parents=True, exist_ok=True)
    models_root.chmod(0o755)
    for profile_id, runtime_prof, member_copies, notice, runtime_members in verified.verified_profiles:
        prof_dir = models_root / profile_id
        prof_dir.mkdir(parents=True, exist_ok=True)
        prof_dir.chmod(0o755)
        before_prof = _inventory_files(tree)
        for m_name, m_src in member_copies:
            shutil.copyfile(m_src, prof_dir / m_name)
            (prof_dir / m_name).chmod(0o444)
        _stage_speech_notice(prof_dir, notice)
        prof_digest = spp_disk.sha256_bytes(
            json.dumps(runtime_members, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        origins.append(
            {
                "kind": "model",
                "name": f"speech-v2-{profile_id}",
                "version": "1",
                "sha256": prof_digest,
                "revision": prof_digest,
                "files": sorted(_inventory_files(tree) - before_prof),
            }
        )
        runtime_profiles[profile_id] = runtime_prof

    # 4. Runtime config file in /etc/spp/speech-v2-profiles.json
    cfg_rel = "/etc/spp/speech-v2-profiles.json"
    cfg_path = tree / "etc/spp/speech-v2-profiles.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    before_cfg = _inventory_files(tree)
    runtime_cfg = {
        "worker_executable": f"/opt/spp/speech-worker/{w_name}",
        "worker_sha256": w_sha,
        "worker_size_bytes": w_size,
        "ort_library": f"/opt/spp/speech-worker/{o_name}",
        "ort_sha256": o_sha,
        "ort_size_bytes": o_size,
        "pool_size": verified.pool_size,
        "num_threads": verified.num_threads,
        "max_queue": verified.max_queue,
        "startup_timeout_s": verified.startup_timeout_s,
        "request_timeout_s": verified.request_timeout_s,
        "shutdown_timeout_s": verified.shutdown_timeout_s,
        "profiles": runtime_profiles,
    }
    cfg_path.write_text(canonical_dumps(runtime_cfg), encoding="utf-8")
    cfg_path.chmod(0o444)
    origins.append(
        {
            "kind": "recipe",
            "name": "speech-v2-config",
            "version": "1",
            "sha256": spp_disk.sha256_file(cfg_path),
            "revision": "",
            "files": sorted(_inventory_files(tree) - before_cfg),
        }
    )

    meta = {
        "speech_v2_manifest_sha256": verified.manifest_sha,
        "speech_v2_profiles": sorted(runtime_profiles.keys()),
        "speech_v2_max_window_ms": verified.max_window_ms,
        "speech_v2_gateway_patch": gw_patch_record,
    }
    return cfg_rel, origins, meta


def verify_and_stage_speech_v2(
    tree: Path,
    manifest_path: Path,
    workspace: Path,
    *,
    repo: Path | None = None,
) -> tuple[str, list[dict[str, object]], dict[str, object]]:
    """Verify pinned speech-v2 artifacts and stage them into the read-only rootfs.

    Validates all manifest inputs, workspace files, repository cleanliness, and
    the preimage-pinned gateway delta before writing any file into ``tree``.
    """
    verified = load_and_verify_speech_v2_manifest(manifest_path, workspace)
    return stage_verified_speech_v2(tree, verified, repo=repo)


def copy_tracked_source(repo: Path, dest: Path, allow: tuple[str, ...] = RUNTIME_SOURCE) -> None:
    # Only what HEAD tracks and the runtime needs: an ignored build/ or cache left behind by
    # `make ci` never reaches the image, and two clean clones at one commit give one tree.
    # File modes come from the index, not from the checkout's umask.
    listing = subprocess.run(["git", "-C", str(repo), "ls-files", "-s", "-z"],
                             capture_output=True, check=True).stdout
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        rel = raw_path.decode("utf-8")
        if not any(rel == a or (a.endswith("/") and rel.startswith(a)) for a in allow):
            continue
        mode = meta.split()[0]
        src, dst = repo / rel, dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if mode == b"120000":
            dst.symlink_to(os.readlink(src))
        elif mode in (b"100644", b"100755"):
            shutil.copyfile(src, dst)
            dst.chmod(0o755 if mode == b"100755" else 0o644)
        else:
            raise SystemExit(f"unsupported tracked entry {rel} (mode {mode.decode()})")


def assemble_serving_rootfs(
    work: Path,
    stage: str,
    paths: dict[str, Path],
    *,
    enable_audio_v2: bool = False,
    audio_v2_max_window_ms: int | None = None,
    speech_v2_config: str | None = None,
) -> tuple[Path, list[dict[str, object]]]:
    tree = work / "rootfs-tree"
    tree.mkdir(parents=True, exist_ok=True)
    origins: list[dict[str, object]] = []

    def _sh(cmd: str) -> subprocess.CompletedProcess[bytes]:
        return spp_disk.run(["/bin/bash", "-euo", "pipefail", "-c", cmd], cwd=work)

    # Base SGLang rootfs copy
    sglang_rootfs = paths["SGLANG_ROOTFS"]
    _sh(f"cp -al {sglang_rootfs}/. {tree}/")
    _sh(f"rm -f {tree}/usr/sbin/sshd {tree}/usr/bin/ssh")
    _sh(
        f"rm -f {tree}/etc/systemd/system/default.target && ln -s /usr/lib/systemd/system/multi-user.target {tree}/etc/systemd/system/default.target"
    )
    for g in ("serial-getty@.service", "getty@.service", "console-getty.service", "getty.target"):
        _sh(f"ln -sf /dev/null {tree}/etc/systemd/system/{g}")
    _sh(f"rm -f {tree}/etc/systemd/system/getty.target.wants/* 2>/dev/null || true")
    # The tree shares inodes with the SGLang input (cp -al): replace, never write through.
    (tree / "etc/machine-id").unlink(missing_ok=True)
    (tree / "etc/machine-id").write_text("00000000000000000000000000000001\n")
    patches = []
    if stage in PROD_STAGES:
        from sglang_patches import apply
        patches = apply(tree)
        (work / "serving-patches.json").write_text(canonical_dumps(patches))
    sglang_files = _inventory_files(tree)
    origins.append(
        {
            "kind": "tree",
            "name": "sglang-base-rootfs",
            "version": "base",
            "sha256": spp_disk.sha256_file(paths["SGLANG_ROOTFS"])
            if paths["SGLANG_ROOTFS"].is_file()
            else "",
            "revision": "",
            "files": sorted(sglang_files - {p["path"] for p in patches}),
        }
    )
    if patches:
        origins.append({"kind": "recipe", "name": "sglang-cache-measurements", "version": "1",
                        "sha256": "", "revision": require_clean_repo(REPO),
                        "files": sorted(p["path"] for p in patches)})

    # Driver debs
    driver_debs = paths["DRIVER_DEBS"]
    driver_extract = work / "driver-extract"
    driver_extract.mkdir(parents=True, exist_ok=True)
    for deb in sorted(driver_debs.glob("*.deb")):
        _sh(f"dpkg-deb -x {deb} {driver_extract}")
        deb_info = subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True)
        deb_pkg = deb.stem
        deb_ver = "unversioned"
        for line in deb_info.stdout.decode("utf-8", errors="ignore").splitlines():
            if line.startswith("Package:"):
                deb_pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                deb_ver = line.split(":", 1)[1].strip()
        origins.append(
            {
                "kind": "deb",
                "name": deb_pkg,
                "version": deb_ver,
                "sha256": spp_disk.sha256_file(deb),
                "revision": "",
                "files": [],
            }
        )

    before_driver = _inventory_files(tree)
    _sh(f"cp -a --remove-destination {driver_extract}/usr/lib/x86_64-linux-gnu/. {tree}/usr/lib/x86_64-linux-gnu/")
    _sh(f"cp -a --remove-destination {driver_extract}/usr/bin/. {tree}/usr/bin/")
    _sh(f"/sbin/ldconfig -r {tree}")
    _sh(f"rm -f {tree}/var/cache/ldconfig/aux-cache")
    driver_added = _inventory_files(tree) - before_driver
    # Associate driver files with the driver debs
    if origins and origins[-1]["kind"] == "deb":
        origins[-1]["files"] = sorted(driver_added)

    # Runtime directories
    for d in (
        "opt/asr-root",
        "opt/asr-site-packages",
        "opt/models/qwen",
        "opt/spp-asr",
        "opt/conf-proc",
        "opt/spp/pydeps",
        "opt/spp/collector-site",
        "opt/sglang",
        "etc/spp",
    ):
        (tree / d).mkdir(parents=True, exist_ok=True)

    # ASR Runtime
    asr_os_root = paths["ASR_OS_ROOT"]
    before_asr = _inventory_files(tree)
    _sh(f"cp -al {asr_os_root}/. {tree}/opt/asr-root/")
    origins.append(
        {
            "kind": "tree",
            "name": "asr-os-root",
            "version": "runtime",
            "sha256": "",
            "revision": "",
            "files": sorted(_inventory_files(tree) - before_asr),
        }
    )

    # ASR site-packages
    asr_site = paths["ASR_SITE"]
    before_site = _inventory_files(tree)
    _sh(f"cp -al {asr_site}/. {tree}/opt/asr-site-packages/")
    origins.append(
        {
            "kind": "tree",
            "name": "asr-site-packages",
            "version": "site-packages",
            "sha256": "",
            "revision": "",
            "files": sorted(_inventory_files(tree) - before_site),
        }
    )

    # libmpdec gap bridge: the ASR root's python3.10 _decimal needs libmpdec.so.3. Expose only
    # libmpdec, from the ASR root itself, on the ASR unit's LD_LIBRARY_PATH (the whole ASR lib dir
    # would shadow the base libc). The files must exist: an empty glob here once shipped an image
    # whose ASR could not import lhotse, and it failed only on the GPU host.
    libmpdec_dir = tree / "opt/asr-libs"
    libmpdec_dir.mkdir(parents=True, exist_ok=True)
    asr_lib = tree / "opt/asr-root/usr/lib/x86_64-linux-gnu"
    for name in ("libmpdec.so.2.5.1", "libmpdec++.so.2.5.1"):
        if not (asr_lib / name).is_file():
            raise SystemExit(f"ASR root lacks {name}")
        _sh(f"cp -a {asr_lib / name} {libmpdec_dir}/")
    _sh(f"ln -sf libmpdec.so.2.5.1 {libmpdec_dir}/libmpdec.so.3")
    _sh(f"ln -sf libmpdec++.so.2.5.1 {libmpdec_dir}/libmpdec++.so.3")

    # Qwen model
    qwen = paths["QWEN"]
    before_qwen = _inventory_files(tree)
    _sh(f"cp -al {qwen}/. {tree}/opt/models/qwen/")
    origins.append(
        {
            "kind": "model",
            "name": "Qwen3.5-4B",
            "version": "model",
            "sha256": "",
            "revision": "qwen",
            "files": sorted(_inventory_files(tree) - before_qwen),
        }
    )

    # Parakeet model
    parakeet = paths["PARAKEET"]
    before_parakeet = _inventory_files(tree)
    _sh(f"cp -a {parakeet} {tree}/opt/spp-asr/parakeet-tdt-0.6b-v3.nemo")
    origins.append(
        {
            "kind": "model",
            "name": "parakeet-tdt-0.6b-v3",
            "version": "0.6b",
            "sha256": PARAKEET_SHA,
            "revision": PARAKEET_SHA,
            "files": sorted(_inventory_files(tree) - before_parakeet),
        }
    )

    # conf-proc source sync
    before_conf = _inventory_files(tree)
    head_rev = require_clean_repo(REPO)
    copy_tracked_source(REPO, tree / "opt/conf-proc")
    origins.append(
        {
            "kind": "git",
            "name": "conf-proc",
            "version": head_rev[:12],
            "sha256": "",
            "revision": head_rev,
            "files": sorted(_inventory_files(tree) - before_conf),
        }
    )

    # pyOpenSSL pydeps
    pydeps = paths["PYDEPS"]
    before_pydeps = _inventory_files(tree)
    _sh(f"cp -a {pydeps}/. {tree}/opt/spp/pydeps/")
    origins.append(
        {
            "kind": "tree",
            "name": "pydeps",
            "version": "pydeps",
            "sha256": "",
            "revision": "",
            "files": sorted(_inventory_files(tree) - before_pydeps),
        }
    )

    # Base units & scripts
    (tree / "etc/systemd/system/spp-gateway.service").write_text(
        unit_gateway(
            stage,
            enable_audio_v2=enable_audio_v2,
            audio_v2_max_window_ms=audio_v2_max_window_ms,
        )
    )
    (tree / "etc/systemd/system/spp-asr.service").write_text(
        unit_asr(stage, speech_v2_config=speech_v2_config)
    )
    (tree / "etc/systemd/system/sglang.service").write_text(unit_sglang(stage))
    stage_model = tree / "opt/spp/stage-model.sh"
    stage_model.parent.mkdir(parents=True, exist_ok=True)
    stage_model.write_text(STAGE_MODEL_SH)
    stage_model.chmod(0o755)

    wants = tree / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    for u in ("spp-gateway.service", "spp-asr.service", "sglang.service"):
        symlink = wants / u
        if not symlink.exists():
            symlink.symlink_to(f"/etc/systemd/system/{u}")

    if stage in PROD_STAGES:
        before_collector = _inventory_files(tree)
        _sh(f"cp -a {paths['COLLECTOR_SITE']}/. {tree}/opt/spp/collector-site/")
        collector_sh = tree / "opt/spp/run-collector.sh"
        collector_sh.write_text(COLLECTOR_SH)
        collector_sh.chmod(0o755)
        origins.append(
            {
                "kind": "tree",
                "name": "collector-site",
                "version": "nv-local-gpu-verifier-2.3.0",
                "sha256": "",
                "revision": "",
                "files": sorted(_inventory_files(tree) - before_collector),
            }
        )

    # Stage-specific artifacts
    if stage in ("1b", "2h"):
        write_historical_report(tree)

    return tree, origins


def bake_gpu(
    work: Path,
    tree: Path,
    paths: dict[str, Path],
    kernel_release: str = KERNEL_RELEASE,
    *,
    check_lockdown: bool = False,
) -> list[dict[str, object]]:
    origins: list[dict[str, object]] = []

    def _sh(cmd: str) -> subprocess.CompletedProcess[bytes]:
        return spp_disk.run(["/bin/bash", "-euo", "pipefail", "-c", cmd], cwd=work)

    stock_deb = paths["STOCK_MODULES_DEB"]
    nv_deb = paths["NV_MODULES_DEB"]
    nv_fw_deb = paths["NV_FIRMWARE_DEB"]
    a24_pkg = paths["A24_PKG"]
    gpu_bringup = REPO / "appliance/gpu-bringup.sh"

    extract_dir = work / "gpu-deb-extract"
    extract_dir.mkdir(parents=True, exist_ok=True)
    _sh(f"dpkg-deb -x {stock_deb} {extract_dir}")
    _sh(f"dpkg-deb -x {nv_deb} {extract_dir}")
    _sh(f"dpkg-deb -x {nv_fw_deb} {extract_dir}")

    for deb in (stock_deb, nv_deb, nv_fw_deb):
        deb_info = subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True)
        deb_pkg = deb.stem
        deb_ver = "unversioned"
        for line in deb_info.stdout.decode("utf-8", errors="ignore").splitlines():
            if line.startswith("Package:"):
                deb_pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                deb_ver = line.split(":", 1)[1].strip()
        origins.append(
            {
                "kind": "deb",
                "name": deb_pkg,
                "version": deb_ver,
                "sha256": spp_disk.sha256_file(deb),
                "revision": "",
                "files": [],
            }
        )

    before_copy = _inventory_files(tree)
    # Both destinations must exist first, or cp makes lib/modules a copy of the kernel's own dir.
    _sh(f"mkdir -p {tree}/lib/modules {tree}/lib/firmware")
    _sh(f"cp -a --remove-destination {extract_dir}/lib/modules/{kernel_release} {tree}/lib/modules/")
    _sh(f"cp -a --remove-destination {extract_dir}/lib/firmware/. {tree}/lib/firmware/")
    modprobe_src = a24_pkg / "usr/bin/nvidia-modprobe"
    if modprobe_src.exists():
        _sh(f"cp -a --remove-destination {modprobe_src} {tree}/usr/bin/")
        (tree / "usr/bin/nvidia-modprobe").chmod(0o4755)
    _sh(f"/sbin/depmod -b {tree} {kernel_release}")

    gpu_sh_dst = tree / "opt/spp/gpu-bringup.sh"
    gpu_sh_dst.parent.mkdir(parents=True, exist_ok=True)
    _sh(f"cp -a {gpu_bringup} {gpu_sh_dst}")
    gpu_sh_dst.chmod(0o755)

    unit = UNIT_GPU_BRINGUP
    if check_lockdown:
        (tree / "etc/systemd/system/spp-lockdown-check.service").write_text(
            "[Unit]\nDescription=Verify kernel integrity lockdown\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            "ExecStart=/usr/bin/python3 -I /opt/conf-proc/lockdown_check.py\n"
        )
        unit = _replace_once(unit, "[Unit]\n",
                             "[Unit]\nRequires=spp-lockdown-check.service\nAfter=spp-lockdown-check.service\n",
                             label="GPU startup integrity check")
    (tree / "etc/systemd/system/spp-gpu-bringup.service").write_text(unit)
    wants = tree / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    symlink = wants / "spp-gpu-bringup.service"
    if not symlink.exists():
        symlink.symlink_to("/etc/systemd/system/spp-gpu-bringup.service")

    gpu_added = _inventory_files(tree) - before_copy
    if origins:
        origins[-1]["files"] = sorted(gpu_added)
    return origins


def install_h100_stack(
    work: Path,
    tree: Path,
    paths: dict[str, Path],
    *,
    overwrite_report: bool,
) -> list[dict[str, object]]:
    origins: list[dict[str, object]] = []

    def _sh(cmd: str) -> subprocess.CompletedProcess[bytes]:
        return spp_disk.run(["/bin/bash", "-euo", "pipefail", "-c", cmd], cwd=work)

    a24_pkg = paths["A24_PKG"]

    before_tpm = _inventory_files(tree)
    _sh(f"cp -a --remove-destination {a24_pkg}/usr/bin/tpm2* {tree}/usr/bin/ 2>/dev/null || true")
    _sh(f"cp -a --remove-destination {a24_pkg}/usr/lib/x86_64-linux-gnu/libtss2* {tree}/usr/lib/x86_64-linux-gnu/ 2>/dev/null || true")
    _sh(f"/sbin/ldconfig -r {tree}")
    _sh(f"rm -f {tree}/var/cache/ldconfig/aux-cache")
    tpm_added = _inventory_files(tree) - before_tpm
    if tpm_added:
        origins.append(
            {
                "kind": "tree",
                "name": "a24-tpm2-stack",
                "version": "tpm2",
                "sha256": "",
                "revision": "",
                "files": sorted(tpm_added),
            }
        )

    if not overwrite_report:
        # prod: the CUDA probe and NVML attest script only ever fed the serial report.
        return origins + bake_gpu(work, tree, paths, check_lockdown=True)

    cuda_probe = paths["CUDA_PROBE"]
    h100_nvml = paths["H100_NVML"]
    before_diag = _inventory_files(tree)
    probe_dst = tree / "opt/spp/spp-diag-cuda-driver"
    probe_dst.parent.mkdir(parents=True, exist_ok=True)
    _sh(f"cp -a {cuda_probe} {probe_dst}")
    probe_dst.chmod(0o755)

    nvml_dst = tree / "opt/spp/h100-nvml-attest.py"
    _sh(f"cp -a {h100_nvml} {nvml_dst}")

    if overwrite_report:
        h100_report = paths["H100_REPORT"]
        report_sh = tree / "opt/spp/r1-report.sh"
        report_sh.write_text(h100_report.read_text())
        report_sh.chmod(0o755)

    diag_added = _inventory_files(tree) - before_diag
    if diag_added:
        origins.append(
            {
                "kind": "recipe",
                "name": "h100-diagnostics",
                "version": "1.0",
                "sha256": "",
                "revision": "",
                "files": sorted(diag_added),
            }
        )

    gpu_origins = bake_gpu(work, tree, paths)
    origins.extend(gpu_origins)
    return origins


def assemble_rootfs_1b(work: Path, paths: dict[str, Path]) -> Path:
    tree, _ = assemble_serving_rootfs(work, "1b", paths)
    return tree


def assemble_rootfs_2h(work: Path, paths: dict[str, Path]) -> Path:
    tree, _ = assemble_serving_rootfs(work, "2h", paths)
    install_h100_stack(work, tree, paths, overwrite_report=True)
    return tree


def assemble_rootfs_prod(
    work: Path,
    paths: dict[str, Path],
    stage: str = "prod",
    *,
    speech_v2_manifest: Path | None = None,
    workspace: Path | None = None,
) -> tuple[Path, list[dict[str, object]], dict[str, object]]:
    verified_v2: VerifiedSpeechV2Manifest | None = None
    speech_v2_cfg_path: str | None = None
    audio_v2_max_window_ms: int | None = None
    if speech_v2_manifest is not None:
        if workspace is None:
            raise SystemExit("workspace is required when --speech-v2-manifest is provided")
        verified_v2 = load_and_verify_speech_v2_manifest(speech_v2_manifest, workspace)
        speech_v2_cfg_path = "/etc/spp/speech-v2-profiles.json"
        audio_v2_max_window_ms = verified_v2.max_window_ms
    tree, origins = assemble_serving_rootfs(
        work,
        "prod",
        paths,
        enable_audio_v2=verified_v2 is not None,
        audio_v2_max_window_ms=audio_v2_max_window_ms,
        speech_v2_config=speech_v2_cfg_path,
    )
    speech_v2_meta: dict[str, object] = {}
    if verified_v2 is not None:
        speech_v2_cfg_path, v2_origins, speech_v2_meta = stage_verified_speech_v2(
            tree, verified_v2, repo=REPO
        )
        origins.extend(v2_origins)
    if stage == "prodtrace":
        before_trace = _inventory_files(tree)
        (tree / "etc/systemd/system/spp-trace-report.service").write_text(TRACE_UNIT)
        trace_sh = tree / "opt/spp/trace-report.sh"
        trace_sh.write_text(TRACE_SH)
        trace_sh.chmod(0o755)
        (tree / "opt/spp/trace-metrics.py").write_text(TRACE_METRICS)
        (tree / "etc/systemd/system/multi-user.target.wants/spp-trace-report.service").symlink_to(
            "/etc/systemd/system/spp-trace-report.service")
        origins.append({"kind": "recipe", "name": "prodtrace-diagnostic", "version": "1.0", "sha256": "",
                        "revision": "", "files": sorted(_inventory_files(tree) - before_trace)})
    stack_origins = install_h100_stack(work, tree, paths, overwrite_report=False)
    origins.extend(stack_origins)

    before_harden = _inventory_files(tree)
    install_prod_hardening(tree, paths["NFT_PKG"])
    harden_added = _inventory_files(tree) - before_harden
    if harden_added:
        origins.append(
            {
                "kind": "recipe",
                "name": "prod-hardening",
                "version": "1.0",
                "sha256": "",
                "revision": "",
                "files": sorted(harden_added),
            }
        )

    harden_service_identities(tree)
    (tree / "etc/systemd/system/spp-health.service").write_text(UNIT_HEALTH)
    (tree / "etc/systemd/system/multi-user.target.wants/spp-health.service").symlink_to(
        "/etc/systemd/system/spp-health.service")
    health_tmpfiles = tree / "etc/tmpfiles.d/spp-health.conf"
    health_tmpfiles.parent.mkdir(parents=True, exist_ok=True)
    health_tmpfiles.write_text("d /run/spp-health 0750 spp-gateway spp-health -\n")
    build_id = tree / "etc/spp/build-id"
    build_id.parent.mkdir(parents=True, exist_ok=True)
    build_id.write_text(compute_build_id(require_clean_repo(REPO), stage, speech_v2_meta) + "\n")
    smoke_imports(tree, speech_v2_config=speech_v2_cfg_path)

    # Ensure all files currently in tree are accounted for
    all_current = _inventory_files(tree)
    claimed: set[str] = set()
    for o in origins:
        claimed.update(o.get("files", []))
    unclaimed = all_current - claimed
    if unclaimed:
        origins.append(
            {
                "kind": "recipe",
                "name": "rootfs-base-files",
                "version": "1.0",
                "sha256": "",
                "revision": "",
                "files": sorted(unclaimed),
            }
        )
    return tree, origins, speech_v2_meta



def harden_service_identities(tree: Path) -> None:
    """Give each serving process its own identity without a privilege escalator."""
    # Detach inherited hardlinks before changing bytes or modes. Input roots are
    # shared by independent builds and their manifest must remain unchanged.
    for name, rows in (
        ("passwd", ["spp-gateway:x:61100:61100::/run/gw:/usr/sbin/nologin",
                    "spp-sglang:x:61101:61101::/run/sglang:/usr/sbin/nologin",
                    "spp-asr:x:61102:61102::/run/asr:/usr/sbin/nologin",
                    "spp-health:x:61103:61103::/run/spp-health:/usr/sbin/nologin",
                    "spp-control:x:61104:61104::/nonexistent:/usr/sbin/nologin"]),
        ("group", ["spp-gateway:x:61100:", "spp-sglang:x:61101:", "spp-asr:x:61102:", "spp-health:x:61103:",
                   "spp-control:x:61104:"]),
    ):
        path = tree / "etc" / name
        old = path.read_text()
        for row in rows:
            fields = row.split(":")
            if any(line.split(":")[0] == fields[0] or line.split(":")[2] == fields[2]
                   for line in old.splitlines() if len(line.split(":")) >= 3):
                raise ValueError("serving identity already exists in base")
        path.unlink()
        path.write_text(old.rstrip() + "\n" + "\n".join(rows) + "\n")
    for unit, user in (("spp-gateway", "spp-gateway"), ("sglang", "spp-sglang"), ("spp-asr", "spp-asr")):
        path = tree / "etc/systemd/system" / (unit + ".service")
        text = path.read_text().replace("[Service]\n", f"[Service]\nUser={user}\nGroup={user}\nNoNewPrivileges=yes\nCapabilityBoundingSet=\n", 1)
        if unit == "spp-gateway":
            text = text.replace("[Unit]\n", "[Unit]\nRequires=spp-boot-evidence.service\nAfter=spp-boot-evidence.service\n", 1)
        path.write_text(text)
    (tree / "etc/systemd/system/spp-boot-evidence.service").write_text("""[Unit]
Description=Pre-service public boot evidence
Requires=spp-tpm-access.service
After=spp-tpm-access.service systemd-pcrphase.service
Before=spp-gateway.service
RefuseManualStart=yes
[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=55
TimeoutStopSec=5
KillMode=control-group
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
UMask=0077
StandardOutput=null
StandardError=null
ExecStart=/usr/bin/python3 -IB /opt/conf-proc/boot_evidence.py
""")
    (tree / "etc/systemd/system/spp-boot-control.service").write_text("""[Unit]
Description=Boot diagnostic failure control
Before=spp-gateway.service
ConditionPathExists=/run/spp-boot-evidence/control
[Service]
Type=oneshot
User=spp-control
Group=spp-control
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
TimeoutStartSec=5
TimeoutStopSec=1
StandardOutput=journal
StandardError=journal
ExecStart=/usr/bin/python3 -IB -c 'import os; raise SystemExit(73 if os.write(2, b"SPP-QUAL-FAIL-73") == 16 else 1)'
""")
    # TPM authorization remains the TPM's own policy. Only the gateway needs
    # device access; neither content-handling service receives it.
    rules = tree / "etc/udev/rules.d"
    rules.mkdir(parents=True, exist_ok=True)
    # A character device needs this tag before systemd exposes its .device unit.
    (rules / "70-spp-tpm.rules").write_text(
        'SUBSYSTEM=="tpmrm", KERNEL=="tpmrm0", TAG+="systemd"\n'
    )
    (tree / "etc/systemd/system/spp-tpm-access.service").write_text("""[Unit]
Description=Grant the attestation gateway access to the TPM resource manager
After=dev-tpmrm0.device
Requires=dev-tpmrm0.device
Before=spp-gateway.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/chgrp spp-gateway /dev/tpmrm0
ExecStart=/usr/bin/chmod 0660 /dev/tpmrm0
""")
    for rel in ("root/.cargo", "root/.rustup", "root/.cache", "root/.nv", "var/cache/apt", "var/lib/apt/lists"):
        path = tree / rel
        if path.is_symlink():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
    for path in tree.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o6000:
            temp = path.with_name(path.name + ".unprivileged")
            shutil.copyfile(path, temp)
            temp.chmod(mode & ~0o6000)
            temp.replace(path)


def _smoke_import_checks(speech_v2_config: str | None = None) -> list[tuple[str, list[str]]]:
    asr_check = "import _decimal, lhotse, nemo.collections.asr, asr_shim"
    gw_check = (
        "import OpenSSL, cryptography, ratls_gateway, ratls_status_proofs; "
        "ratls_status_proofs.Collateral()"
    )
    if speech_v2_config is not None:
        asr_check = (
            "import _decimal, lhotse, nemo.collections.asr, asr_shim, asr_shim_v2, speech_v2_wire; "
            f"speech_v2_wire.load_v2_profiles_config({speech_v2_config!r})"
        )
        gw_check = (
            "import OpenSSL, cryptography, ratls_gateway, ratls_gateway_v2, ratls_status_proofs; "
            "ratls_status_proofs.Collateral()"
        )
    return [
        ("asr", ["PYTHONPATH=/opt/asr-site-packages:/opt/conf-proc", "LD_LIBRARY_PATH=/opt/asr-libs",
                 "/opt/asr-root/usr/bin/python3.10", "-c",
                 asr_check]),
        ("gateway", ["PYTHONPATH=/opt/conf-proc:/opt/spp/pydeps", "/usr/bin/python3", "-c",
                     gw_check]),
        ("collector", ["PYTHONPATH=/opt/spp/collector-site", "SPP_NVIDIA_VERIFIER_SRC=/opt/spp/collector-site",
                       "/usr/bin/python3", "-c",
                       "import sys; sys.path.insert(0, '/opt/conf-proc'); import ratls_collector as c; "
                       "c._vendor_import(); c._amd_verifier()"]),
        # the unit's cache environment; USER because the build sandbox's uid has no passwd entry
        ("sglang", ["USER=root", "XDG_CACHE_HOME=/run/.cache", "HF_HOME=/run/hf",
                    "TORCHINDUCTOR_CACHE_DIR=/run/inductor", "TRITON_CACHE_DIR=/run/triton",
                    "OUTLINES_CACHE_DIR=/run/outlines", "/usr/bin/python3", "-c", "import sglang.launch_server"]),
    ]


def smoke_imports(tree: Path, *, speech_v2_config: str | None = None) -> None:
    """Each interpreter in the image imports what its unit runs, executed inside the image tree
    with that unit's environment and no network. A missing library or module fails the build
    here rather than restart-looping on the H100."""
    base = ["bwrap", "--ro-bind", str(tree), "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run",
            "--tmpfs", "/tmp", "--unshare-net", "--die-with-parent", "--chdir", "/run", "--", "/usr/bin/env", "-i",
            "PATH=/usr/bin:/bin", "HOME=/run", "TMPDIR=/tmp", "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1",
            "HF_HUB_OFFLINE=1", "TRANSFORMERS_OFFLINE=1"]
    for name, argv in _smoke_import_checks(speech_v2_config=speech_v2_config):
        result = subprocess.run(base + argv, capture_output=True, text=True, timeout=900)
        if result.returncode != 0:
            raise SystemExit(f"{name} imports fail inside the image:\n{result.stderr[-2000:]}")


def compile_r1_init(work: Path, *, stage: str = "1a") -> Path:
    # The flags the qualified boots' init was built with.
    out = work / "spp-diag-handoff"
    spp_disk.run(
        [
            "/usr/bin/gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-DSPP_R1_SYSTEMD_INIT", "-static", "-Os",
            *(["-DSPP_R1_GPT_PIN"] if stage in PROD_STAGES else []),
            str(REPO / "spp-diag-runtime-src/spp_diag_handoff.c"),
            "-o", str(out),
        ],
        cwd=work,
    )
    out.chmod(0o555)
    return out


def compile_marker(work: Path) -> Path:
    marker_c = work / "marker.c"
    marker_c.write_text(
        """#include <fcntl.h>
#include <unistd.h>
int main(void) {
    int fd = open("/dev/ttyS0", O_WRONLY);
    if (fd >= 0) {
        write(fd, "SPP-R1-1A-MARKER-OK\\n", 20);
        close(fd);
    }
    return 0;
}
"""
    )
    out = work / "spp-r1-marker"
    spp_disk.run(
        ["/usr/bin/gcc", "-O2", "-static", str(marker_c), "-o", str(out)],
        cwd=work,
    )
    spp_disk.run(["/usr/bin/strip", str(out)], cwd=work)
    return out


def build_rootfs_tree(work: Path, marker: Path) -> Path:
    tree = work / "rootfs-tree"
    tree.mkdir(parents=True, exist_ok=True)
    for d in ("bin", "sbin", "usr/bin", "usr/sbin", "etc", "dev", "proc", "sys", "run"):
        (tree / d).mkdir(parents=True, exist_ok=True)
    shutil.copy2(marker, tree / "bin/spp-r1-marker")
    (tree / "bin/spp-r1-marker").chmod(0o755)
    (tree / "etc/spp-r1-marker").write_text("spp-r1-1a-marker\n")
    return tree


def build_initramfs_r1(
    work: Path,
    init_bin: Path,
    paths: dict[str, Path],
    *,
    build_epoch: int = BUILD_EPOCH,
    expected_gpt: Path | None = None,
) -> Path:
    # The layout the init expects: it mounts proc/sys/devtmpfs onto /proc, /sys and /dev, opens
    # the verity root at /mnt/spp-diag-root, and loads /modules/dm-bufio.ko and dm-verity.ko.
    directories = (".", "dev", "dev/mapper", "mnt", "mnt/spp-diag-root", "modules", "proc", "sys")
    files = {"spp-diag-handoff": (init_bin, stat.S_IFREG | 0o555)}
    if expected_gpt is not None:
        if expected_gpt.stat().st_size != 16384:
            raise ValueError("invalid expected GPT array size")
        files["spp-gpt-array.bin"] = (expected_gpt, stat.S_IFREG | 0o444)
    for mod_name in R1_MODULES:
        mod_path = paths["MODULE_DIR"] / mod_name
        if not mod_path.exists():
            raise SystemExit(f"required module {mod_name} not found in {paths['MODULE_DIR']}")
        files[f"modules/{mod_name}"] = (mod_path, stat.S_IFREG | 0o444)
    entries: list[bytes] = []
    ino = 1
    for directory in sorted(directories, key=lambda v: (v.count("/"), v)):
        entries.append(spp_disk.newc_entry(directory, stat.S_IFDIR | 0o755, b"", ino, build_epoch=build_epoch))
        ino += 1
    for name, (source, mode) in sorted(files.items()):
        entries.append(spp_disk.newc_entry(name, mode, source.read_bytes(), ino, build_epoch=build_epoch))
        ino += 1
    entries.append(spp_disk.newc_entry("TRAILER!!!", stat.S_IFREG, b"", ino, build_epoch=build_epoch))
    initramfs_cpio = work / "initramfs.cpio"
    spp_disk.write_bytes(initramfs_cpio, b"".join(entries), 0o444)
    return initramfs_cpio


def generate_signer(
    work: Path, *, ephemeral: bool = False, signer_dir: Path | None = None
) -> tuple[Path, Path, Path]:
    if ephemeral:
        key = work / "spp-ephemeral.key"
        cert = work / "spp-ephemeral-cert.pem"
        spp_disk.run(
            [
                "/usr/bin/openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "3650",
                "-nodes",
                "-subj",
                "/CN=sol pbc SPP R1 diagnostic signer/O=sol pbc",
            ],
            cwd=work,
        )
        return key, cert, Path("/dev/null")

    if signer_dir is None:
        raise SystemExit("--signer-dir is required unless --ephemeral-signer is given")
    enc_key = signer_dir / "spp-secureboot-1.key"
    pass_file = signer_dir / "spp-secureboot-1.pass"
    cert = signer_dir / "spp-secureboot-1-cert.pem"
    if not (enc_key.exists() and pass_file.exists() and cert.exists()):
        raise SystemExit(f"signer files missing in {signer_dir}")
    # sbsign cannot prompt: decrypt into the work dir (0600); main() deletes it after signing.
    key = work / "signer.key"
    key.unlink(missing_ok=True)
    spp_disk.run(["/usr/bin/openssl", "pkey", "-in", str(enc_key), "-passin", f"file:{pass_file}",
                  "-out", str(key)], cwd=work)
    key.chmod(0o600)
    return key, cert, pass_file


def build_uki(
    work: Path,
    cmdline: Path,
    initramfs: Path,
    key: Path,
    cert_pem: Path,
    paths: dict[str, Path],
    *,
    build_epoch: int = BUILD_EPOCH,
    kernel_release: str = KERNEL_RELEASE,
) -> Path:
    initramfs_gz = work / "initramfs.cpio.gz"
    res = spp_disk.run(
        offline(["gzip", "-9", "-n", "-c", str(initramfs)]),
        cwd=work,
        env={"PATH": "/usr/bin:/bin"},
    )
    initramfs_gz.write_bytes(res.stdout)
    initramfs = initramfs_gz

    pefile_root = work / "pefile-root"
    spp_disk.run(
        offline(["dpkg-deb", "-x", str(paths["PEFILE_DEB"]), str(pefile_root)]),
        cwd=work,
    )

    os_release = work / "os-release"
    os_release.write_text("ID=spp-r1\nNAME=SPP R1 sealed image\nVERSION_ID=1\n")

    unsigned = work / "r1-unsigned.efi"
    signed = work / "r1.efi"
    env = {
        "PATH": "/usr/bin:/usr/sbin:/bin:/sbin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "PYTHONPATH": str(pefile_root / "usr/lib/python3/dist-packages"),
        "SOURCE_DATE_EPOCH": str(build_epoch),
    }

    spp_disk.run(
        offline(
            [
                sys.executable,
                str(paths["UKIFY"]),
                "build",
                "--linux",
                str(paths["KERNEL_BZIMAGE"]),
                "--initrd",
                str(initramfs),
                "--cmdline",
                "@" + str(cmdline),
                "--os-release",
                "@" + str(os_release),
                "--uname",
                kernel_release,
                "--stub",
                str(paths["STUB"]),
                "--output",
                str(unsigned),
            ]
        ),
        cwd=work,
        env=env,
    )

    faketime = Path("/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1")
    if not faketime.is_file():
        raise SystemExit("pinned signing-time library is missing; use the toolchain root")
    spp_disk.run(
        offline(
            [
                "/usr/bin/sbsign",
                "--key",
                str(key),
                "--cert",
                str(cert_pem),
                "--output",
                str(signed),
                str(unsigned),
            ]
        ),
        cwd=work,
        # sbsign 0.9.4 inserts OpenSSL's wall-clock signingTime and does not
        # honor SOURCE_DATE_EPOCH. Freeze only this subprocess to the build
        # epoch; keep monotonic time real and verify at the actual current time.
        env={"PATH": "/usr/bin:/bin", "TZ": "UTC",
             "LD_PRELOAD": str(faketime),
             "FAKETIME": datetime.datetime.fromtimestamp(build_epoch, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
             "FAKETIME_DONT_FAKE_MONOTONIC": "1"},
    )
    spp_disk.run(
        offline(["/usr/bin/sbverify", "--cert", str(cert_pem), str(signed)]),
        cwd=work,
    )
    signed.chmod(0o444)
    return signed


# Tools whose output reaches the image or UKI. toolchain.py supplies their pinned
# package closure; record the actual executables as additional build provenance.
BUILD_TOOLS: Final = ("/usr/bin/gcc", "/usr/libexec/gcc/x86_64-linux-gnu/13/cc1", "/usr/bin/as", "/usr/bin/ld",
                      "/usr/lib/x86_64-linux-gnu/libc.a", "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1", "/bin/sh", "/sbin/ldconfig", "/sbin/ldconfig.real", "/sbin/depmod", "/usr/bin/mksquashfs",
                      "/usr/sbin/veritysetup", "/usr/bin/gzip", "/usr/sbin/sgdisk", "/usr/bin/sbsign",
                      "/usr/bin/dpkg-deb", "/usr/bin/python3", "/usr/bin/bwrap")


def build_environment() -> list[dict[str, str]]:
    rows = []
    for tool in BUILD_TOOLS:
        real = Path(tool).resolve()
        owner = subprocess.run(["dpkg-query", "-S", str(real)], capture_output=True, text=True)
        package = owner.stdout.split(":", 1)[0].strip() if owner.returncode == 0 else ""
        # merged /usr: dpkg may record the path under either prefix
        for alias in (tool, tool.replace("/usr/sbin/", "/sbin/"), tool.replace("/sbin/", "/usr/sbin/")):
            if package:
                break
            owner = subprocess.run(["dpkg-query", "-S", alias], capture_output=True, text=True)
            package = owner.stdout.split(":", 1)[0].strip() if owner.returncode == 0 else ""
        version = ""
        if package:
            version = subprocess.run(["dpkg-query", "-W", "-f=${Version}", package.split(",")[0]],
                                     capture_output=True, text=True).stdout.strip()
        rows.append({"tool": tool, "resolved": str(real), "sha256": spp_disk.sha256_file(real),
                     "package": package, "version": version})
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SPP sealed appliance build recipe")
    parser.add_argument(
        "--stage",
        choices=("1a", "1b", "2h", *PROD_STAGES),
        default="1a",
        help="Appliance stage to build",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Path to workspace with staged inputs",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to input manifest JSON (defaults to appliance/input-manifest.json)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse existing rootfs.img if present",
    )
    parser.add_argument(
        "--signer-dir",
        type=Path,
        default=None,
        help="Directory holding the Secure Boot signer (key, passphrase, certificate)",
    )
    parser.add_argument(
        "--work",
        type=Path,
        default=None,
        help="Build output directory (default WORKSPACE/r1-build/work-STAGE)",
    )
    parser.add_argument(
        "--ephemeral-signer",
        action="store_true",
        help="Use ephemeral RSA key instead of vault signer",
    )
    parser.add_argument(
        "--speech-v2-manifest",
        type=Path,
        default=None,
        help="Opt-in speech v2 manifest JSON pinning worker, ORT, notices, and enabled profiles (prod/prodtrace only)",
    )
    args = parser.parse_args(argv)
    # Directory and file modes in the image must not depend on the builder's umask.
    os.umask(0o022)

    stage = args.stage
    if args.speech_v2_manifest is not None and stage not in PROD_STAGES:
        raise SystemExit("--speech-v2-manifest is only supported with prod or prodtrace stages")
    ws = (
        args.workspace
        or (Path(os.environ["SPP_APPLIANCE_WORKSPACE"]) if "SPP_APPLIANCE_WORKSPACE" in os.environ else None)
        or (Path.cwd() / "spp-appliance-workspace")
    )
    manifest_path = args.manifest or (REPO / "appliance/input-manifest.json")
    work = args.work or (ws / "r1-build" / f"work-{stage}")
    work.mkdir(parents=True, exist_ok=True)
    (work / "generated").mkdir(parents=True, exist_ok=True)
    (work / "evidence").mkdir(parents=True, exist_ok=True)

    run_id = f"spp-r1-260906-{stage}"
    cmd_prefix = offline([])

    # Verify input manifest
    if not manifest_path.exists():
        raise SystemExit(f"manifest {manifest_path} does not exist")
    manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    paths = verify_inputs(manifest_raw, stage, ws)

    # Write verified input manifest
    manifest_raw["status"] = "verified"
    (work / "input-manifest.json").write_text(canonical_dumps(manifest_raw))

    # Verify clean git repo
    git_head = require_clean_repo(REPO)

    if not args.ephemeral_signer and args.signer_dir is None:
        raise SystemExit("--signer-dir is required unless --ephemeral-signer is given")

    # Compile handoff init
    init_bin = compile_r1_init(work, stage=stage)

    # Assemble Rootfs
    origins: list[dict[str, object]] = []
    speech_v2_meta: dict[str, object] = {}
    if stage == "1a":
        marker_bin = compile_marker(work)
        tree = build_rootfs_tree(work, marker_bin)
        rootfs = spp_disk.build_rootfs(work, tree, build_epoch=BUILD_EPOCH, command_prefix=cmd_prefix)
    elif stage == "1b":
        tree = assemble_rootfs_1b(work, paths)
        rootfs = build_squashfs_1b(work, tree, build_epoch=BUILD_EPOCH, resume=args.resume, command_prefix=cmd_prefix)
    elif stage == "2h":
        tree = assemble_rootfs_2h(work, paths)
        rootfs = build_squashfs_1b(work, tree, build_epoch=BUILD_EPOCH, resume=args.resume, command_prefix=cmd_prefix)
    elif stage in PROD_STAGES:
        tree, origins, speech_v2_meta = assemble_rootfs_prod(
            work,
            paths,
            stage,
            speech_v2_manifest=args.speech_v2_manifest,
            workspace=ws,
        )
        rootfs = build_squashfs_1b(work, tree, build_epoch=BUILD_EPOCH, resume=args.resume, command_prefix=cmd_prefix)
    else:
        raise SystemExit(f"unknown stage {stage}")

    # Verity
    verity, _, root_hash = spp_disk.build_verity(work, rootfs, run_id=run_id, command_prefix=cmd_prefix)

    # Partition identities and geometry are known before signing the UKI.
    import uuid
    partuuids = {
        name: str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}:{name}"))
        for name in ("esp", "root", "verity", "binding")
    }
    disk_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}:disk"))
    expected_gpt = None
    expected_gpt_path = None
    if stage in PROD_STAGES:
        expected_gpt = spp_layout.entry_array(rootfs.stat().st_size, verity.stat().st_size, partuuids)
        expected_gpt_path = work / "spp-gpt-array.bin"
        spp_disk.write_bytes(expected_gpt_path, expected_gpt, 0o444)

    # Initramfs
    initramfs = build_initramfs_r1(work, init_bin, paths, build_epoch=BUILD_EPOCH,
                                 expected_gpt=expected_gpt_path)

    # For prod stage: emit origins & SBOM outside rootfs
    if stage in PROD_STAGES:
        (work / "image-origins.json").write_text(canonical_dumps(origins))
        boot_meta = {
            "stub": paths["STUB"],
            "kernel_bzimage": paths["KERNEL_BZIMAGE"],
            "initrd": initramfs,
            "kernel_release": KERNEL_RELEASE,
            "ukify": paths["UKIFY"],
        }
        sbom_doc = generate_image_sbom(tree, origins, boot_meta, build_epoch=BUILD_EPOCH)
        (work / "image-sbom.json").write_text(canonical_dumps(sbom_doc))
        check_image_sbom(tree, sbom_doc)

    # Cmdline & UKI
    cmdline = build_cmdline(
        work,
        partuuids["root"],
        partuuids["verity"],
        partuuids["binding"],
        root_hash,
        stage=stage,
    )
    # The decrypted production key exists only for the signing step, whatever happens in it.
    key, cert_pem, _ = generate_signer(work, ephemeral=args.ephemeral_signer, signer_dir=args.signer_dir)
    try:
        uki = build_uki(
            work,
            cmdline,
            initramfs,
            key,
            cert_pem,
            paths,
            build_epoch=BUILD_EPOCH,
            kernel_release=KERNEL_RELEASE,
        )
    finally:
        if not args.ephemeral_signer:
            key.unlink(missing_ok=True)

    # Synthetic binding
    binding = (
        b"SPP-R1-BINDING-V1\0"
        + bytes.fromhex(root_hash)
        + bytes.fromhex(spp_disk.sha256_file(uki))
    )
    binding += b"\0" * (1024 * 1024 - len(binding))

    # Assemble Disk
    if stage == "1a":
        vhd, layout = spp_disk.build_disk(
            work,
            uki,
            rootfs,
            verity,
            binding,
            partuuids,
            disk_guid,
            mtools_root=paths["MTOOLS_ROOT"],
            run_id=run_id,
            build_epoch=BUILD_EPOCH,
            command_prefix=cmd_prefix,
        )
    else:
        vhd, layout = build_disk_r1(
            work,
            uki,
            rootfs,
            verity,
            binding,
            partuuids,
            disk_guid,
            mtools_root=paths["MTOOLS_ROOT"],
            run_id=run_id,
            build_epoch=BUILD_EPOCH,
            command_prefix=cmd_prefix,
            expected_gpt=expected_gpt,
        )

    # Certificate DER sha256
    cert_res = subprocess.run(
        ["/usr/bin/openssl", "x509", "-in", str(cert_pem), "-outform", "DER"],
        capture_output=True,
        check=True,
    )
    cert_der_sha = spp_disk.sha256_bytes(cert_res.stdout)

    manifest = {
        "schema": "sol-spp-r1-build/v1",
        "stage": stage,
        "run_id": run_id,
        "git_head": git_head,
        "git_status_porcelain": "",
        "kernel_release": KERNEL_RELEASE,
        "kernel_bzimage_sha256": spp_disk.sha256_file(paths["KERNEL_BZIMAGE"]),
        "artifact_state": "diagnostic_unqualified",
        "root_hash": root_hash,
        "cmdline": cmdline.read_text(encoding="ascii").strip(),
        "cmdline_sha256": spp_disk.sha256_file(cmdline),
        "signer_cert_der_sha256": cert_der_sha,
        "uki_sha256": spp_disk.sha256_file(uki),
        "uki_size": uki.stat().st_size,
        "rootfs_sha256": spp_disk.sha256_file(rootfs),
        "verity_sha256": spp_disk.sha256_file(verity),
        "initramfs_sha256": spp_disk.sha256_file(initramfs),
        "vhd": {
            "path": str(vhd.relative_to(ws)),
            "virtual_size_bytes": layout["virtual_size_bytes"],
            "vhd_size_bytes": layout["vhd_size_bytes"],
            "footer_sha256": layout["footer_sha256"],
            "disk_guid": layout["disk_guid"],
            "partitions": layout["partitions"],
        },
        "partuuids": partuuids,
        "build_environment": build_environment(),
    }
    if speech_v2_meta:
        manifest.update(speech_v2_meta)

    manifest_file = work / "build-manifest.json"
    manifest_file.write_text(canonical_dumps(manifest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
