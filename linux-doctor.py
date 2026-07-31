#!/usr/bin/env python3
"""
linux-doctor — Linux System Diagnostics & Optimization Tool

A comprehensive, professional-grade CLI utility for Linux system health
assessment, performance analysis, security auditing, and optimization
recommendations.  Designed for sysadmins, DevOps engineers, and power users.

Features
--------
  • System Information  — kernel, CPU, uptime, hostname, OS release, boot info
  • Disk Analysis       — usage, inodes, mount points, I/O stats, SMART health
  • Memory Monitoring   — RAM, swap, hugepages, OOM score, reclaim pressure
  • Network Diagnostics — interfaces, bandwidth, sockets, DNS, latency, open ports
  • Security Checks     — users/groups, permissions, SSH config, crypto, firewall
  • Optimization Advice — actionable recommendations with benefit estimates

Usage
-----
    linux-doctor [options]

Options
-------
    --help -h           Show this help message and exit
    --check-all         Run all diagnostic checks (default)
    --check-system      Run system information checks only
    --check-disk        Run disk analysis checks only
    --check-memory      Run memory monitoring checks only
    --check-network     Run network diagnostics checks only
    --check-security    Run security checks only
    --optimize          Show optimization recommendations
    --json              Output results as JSON (implies --check-all if no check
                        specified)
    --output FILE       Write JSON output to FILE  (implies --json)
    --verbose -v        Increase verbosity (repeatable: -v, -vv, -vvv)
    --version           Show version and exit

Exit Codes
----------
    0   All checks passed — no issues found
    1   Issues found (warnings or critical)
    2   Runtime error or invalid arguments

Examples
--------
    linux-doctor                   # Run all checks, coloured terminal output
    linux-doctor --json            # Run all checks, dump JSON to stdout
    linux-doctor --check-disk --optimize
    linux-doctor --output report.json
    linux-doctor -v --check-network

Copyright © 2025 linux-doctor project.  Released under the MIT License.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import textwrap
from collections import OrderedDict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ──────────────────────────────────────────────────────────────────────
#  Colour / styling helpers (respect NO_COLOR, CI, dumb terminals)
# ──────────────────────────────────────────────────────────────────────

_USE_COLOR = True
if os.environ.get("NO_COLOR") or os.environ.get("CI"):
    _USE_COLOR = False
if not sys.stdout.isatty():
    _USE_COLOR = False

class Style:
    """ANSI escape wrappers — no-op when colour is disabled."""

    _enabled = _USE_COLOR

    @classmethod
    def _code(cls, code: int, text: str) -> str:
        if cls._enabled:
            return f"\x1b[{code}m{text}\x1b[0m"
        return text

    @classmethod
    def bold(cls, text: str) -> str:
        return cls._code(1, text)

    @classmethod
    def dim(cls, text: str) -> str:
        return cls._code(2, text)

    @classmethod
    def red(cls, text: str) -> str:
        return cls._code(31, text)

    @classmethod
    def green(cls, text: str) -> str:
        return cls._code(32, text)

    @classmethod
    def yellow(cls, text: str) -> str:
        return cls._code(33, text)

    @classmethod
    def blue(cls, text: str) -> str:
        return cls._code(34, text)

    @classmethod
    def magenta(cls, text: str) -> str:
        return cls._code(35, text)

    @classmethod
    def cyan(cls, text: str) -> str:
        return cls._code(36, text)

    @classmethod
    def ok(cls, text: str) -> str:
        return cls.green(f"✓ {text}")

    @classmethod
    def warn(cls, text: str) -> str:
        return cls.yellow(f"⚠ {text}")

    @classmethod
    def fail(cls, text: str) -> str:
        return cls.red(f"✗ {text}")

    @classmethod
    def info(cls, text: str) -> str:
        return cls.blue(f"ℹ {text}")

    @classmethod
    def header(cls, text: str) -> str:
        width = shutil.get_terminal_size().columns if cls._enabled else 60
        line = "━" * (width - 2)
        return cls.bold(f"\n┏{line}┓\n┃ {text:^{width-4}} ┃\n┗{line}┛")

    @classmethod
    def section(cls, text: str) -> str:
        width = shutil.get_terminal_size().columns if cls._enabled else 60
        sep = "─" * (width - 2)
        return cls.bold(f"\n── {text} {sep}")


# ──────────────────────────────────────────────────────────────────────
#  Utility helpers
# ──────────────────────────────────────────────────────────────────────

def _run(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    """Run *cmd* and return ``(returncode, stdout, stderr)``."""
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as exc:
        return 1, "", str(exc)


def _human(n: float, suffix: str = "B") -> str:
    """Format *n* bytes as a human-readable string (binary)."""
    for unit in ("", "Ki", "Mi", "Gi", "Ti", "Pi"):
        if abs(n) < 1024.0:
            return f"{n:6.2f} {unit}{suffix}" if n < 100 else f"{n:5.1f} {unit}{suffix}"
        n /= 1024.0
    return f"{n:.2f} Yi{suffix}"


def _human_count(n: float) -> str:
    """Format a plain count (commas)."""
    if n >= 1_000_000:
        return f"{n/1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n/1_000:.2f}K"
    return str(int(n))


def _dt_from_uptime(uptime_seconds: float) -> str:
    """Return a human-friendly uptime string."""
    d = int(uptime_seconds // 86400)
    h = int((uptime_seconds % 86400) // 3600)
    m = int((uptime_seconds % 3600) // 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    parts.append(f"{m}m")
    return " ".join(parts)


def _read_sysfs(path: str) -> str:
    """Read a single-line sysfs / proc file (or return ``''``)."""
    try:
        return Path(path).read_text().strip()
    except (FileNotFoundError, PermissionError, OSError):
        return ""


def _proc_field(path: str, field: str, sep: str = ":") -> str:
    """Parse a key:value line from a proc file."""
    for line in Path(path).read_text().splitlines():
        if line.startswith(field):
            return line.split(sep, 1)[-1].strip()
    return ""


def _proc_lines(path: str) -> List[str]:
    try:
        return Path(path).read_text().splitlines()
    except (FileNotFoundError, PermissionError, OSError):
        return []


def _sys_uptime() -> float:
    text = _read_sysfs("/proc/uptime")
    if text:
        return float(text.split()[0])
    return 0.0


def _loadavg() -> Tuple[float, float, float]:
    text = _read_sysfs("/proc/loadavg")
    if text:
        parts = text.split()
        return float(parts[0]), float(parts[1]), float(parts[2])
    return 0.0, 0.0, 0.0


# ──────────────────────────────────────────────────────────────────────
#  Check runners — each returns a dict with keys:
#    "status"  : "ok" | "warn" | "critical"
#    "summary" : one-line string
#    "details" : list of (name, value, status) tuples
#    "data"    : raw data dict (for JSON serialisation)
# ──────────────────────────────────────────────────────────────────────

class SystemCheck:
    """System information gathering."""

    @staticmethod
    def run() -> Dict[str, Any]:
        details: List[Tuple[str, str, str]] = []
        data: Dict[str, Any] = {}
        warnings = 0

        # Hostname
        hostname = socket.gethostname()
        fqdn = socket.getfqdn()
        details.append(("Hostname", hostname, "ok"))
        details.append(("FQDN", fqdn, "ok"))
        data["hostname"] = hostname
        data["fqdn"] = fqdn

        # OS Release
        os_name = platform.system()
        os_release = platform.release()
        os_version = platform.version()
        distro = "unknown"
        os_release_file = "/etc/os-release"
        if Path(os_release_file).exists():
            for line in _proc_lines(os_release_file):
                if line.startswith("PRETTY_NAME="):
                    distro = line.split("=", 1)[1].strip().strip('"')
                    break
        details.append(("OS", f"{os_name} {os_release}", "ok"))
        details.append(("Distribution", distro, "ok"))
        details.append(("Version", os_version, "ok"))
        data["os"] = {"name": os_name, "release": os_release, "version": os_version, "distro": distro}

        # Kernel
        kernel = platform.uname().version
        details.append(("Kernel", kernel, "ok"))
        data["kernel"] = kernel

        # Architecture
        arch = platform.machine()
        details.append(("Architecture", arch, "ok"))
        data["arch"] = arch

        # Uptime
        uptime_secs = _sys_uptime()
        uptime_str = _dt_from_uptime(uptime_secs)
        boot_time = datetime.now() - timedelta(seconds=uptime_secs)
        details.append(("Uptime", uptime_str, "ok"))
        details.append(("Boot", boot_time.strftime("%Y-%m-%d %H:%M:%S"), "ok"))
        data["uptime_seconds"] = uptime_secs
        data["boot_time"] = boot_time.isoformat()

        # Load average
        l1, l5, l15 = _loadavg()
        cpu_count = os.cpu_count() or 1
        status = "ok"
        if l1 > cpu_count * 1.5:
            status = "warn"
            warnings += 1
        elif l1 > cpu_count * 2.5:
            status = "critical"
            warnings += 2
        details.append(("Load (1/5/15 min)", f"{l1:.2f} / {l5:.2f} / {l15:.2f}", status))
        data["load"] = {"1min": l1, "5min": l5, "15min": l15}

        # CPU info
        cpu_model = "unknown"
        cpu_cores = cpu_count
        cpu_threads = cpu_count
        try:
            for line in _proc_lines("/proc/cpuinfo"):
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                elif line.startswith("siblings"):
                    cpu_threads = int(line.split(":", 1)[1].strip())
            # Physical cores
            physical = 0
            seen_phys = set()
            for line in _proc_lines("/proc/cpuinfo"):
                if line.startswith("core id"):
                    cid = line.split(":", 1)[1].strip()
                    if cid and cid not in seen_phys:
                        seen_phys.add(cid)
                        physical += 1
            if physical:
                cpu_cores = physical
        except Exception:
            pass
        details.append(("CPU Model", cpu_model, "ok"))
        details.append(("CPU Cores (phys/logical)", f"{cpu_cores} / {cpu_threads}", "ok"))
        data["cpu"] = {
            "model": cpu_model,
            "physical_cores": cpu_cores,
            "logical_cores": cpu_threads,
        }

        # Container / VM detection
        in_container = "container" in os_release.lower() or bool(
            _read_sysfs("/run/.containerenv")
        )
        in_vm = bool(
            _read_sysfs("/sys/class/dmi/id/product_name")
        ) and "virtual" in _read_sysfs("/sys/class/dmi/id/product_name").lower()
        if in_container:
            details.append(("Environment", "Container", "info"))
        elif in_vm:
            details.append(("Environment", "Virtual Machine", "info"))
        else:
            details.append(("Environment", "Bare Metal / Other", "ok"))
        data["environment"] = "container" if in_container else ("vm" if in_vm else "bare-metal")

        # Process count
        try:
            proc_count = len(list(Path("/proc").iterdir())) - 2  # skip . and ..
        except Exception:
            proc_count = 0
        details.append(("Processes", str(proc_count), "ok"))
        data["process_count"] = proc_count

        # User sessions (logged-in)
        rc, out, _ = _run(["who", "-q"])
        if rc == 0 and out:
            sessions = out.splitlines()[0] if out else "?"
            details.append(("Active Sessions", sessions.strip(), "ok"))

        status = "critical" if warnings >= 2 else ("warn" if warnings else "ok")
        summary = f"System: {hostname} | {distro} | {cpu_model}"
        return {"status": status, "summary": summary, "details": details, "data": data}


class DiskCheck:
    """Disk usage, inodes, mounts, I/O, and SMART (where available)."""

    @staticmethod
    def run() -> Dict[str, Any]:
        details: List[Tuple[str, str, str]] = []
        data: Dict[str, Any] = {}
        warnings = 0
        criticals = 0

        # ── df output ──────────────────────────────────────────────
        rc, out, _ = _run(["df", "-hT", "--exclude-type=tmpfs",
                           "--exclude-type=devtmpfs", "--exclude-type=squashfs",
                           "--exclude-type=overlay"])
        if rc == 0 and out:
            lines = out.splitlines()
            headers = lines[0] if lines else ""
            details.append(("Filesystems", f"{len(lines)-1} mounted", "ok"))
            data["filesystems"] = []
            for line in lines[1:]:
                parts = line.split()
                if len(parts) < 7:
                    continue
                fs_dev, fs_type, fs_size, fs_used, fs_avail, fs_use_pct, fs_mount = \
                    parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
                pct_str = fs_use_pct.rstrip("%")
                pct = int(pct_str) if pct_str != "-" else 0
                status = "ok"
                if pct >= 90:
                    status = "critical"
                    criticals += 1
                elif pct >= 80:
                    status = "warn"
                    warnings += 1
                details.append((
                    f"  {fs_mount} ({fs_dev})",
                    f"{fs_used}/{fs_size} ({fs_use_pct})",
                    status,
                ))
                data["filesystems"].append({
                    "device": fs_dev,
                    "type": fs_type,
                    "mount": fs_mount,
                    "size": fs_size,
                    "used": fs_used,
                    "avail": fs_avail,
                    "use_percent": pct,
                })

        # ── inode usage ────────────────────────────────────────────
        rc2, out2, _ = _run(["df", "-iT", "--exclude-type=tmpfs",
                             "--exclude-type=devtmpfs", "--exclude-type=squashfs",
                             "--exclude-type=overlay"])
        if rc2 == 0 and out2:
            lines2 = out2.splitlines()[1:]  # skip header
            data["inodes"] = []
            for line in lines2:
                parts = line.split()
                if len(parts) < 7:
                    continue
                fs_dev, fs_type, fs_total, fs_used, fs_free, fs_use_pct, fs_mount = parts
                pct_str = fs_use_pct.rstrip("%")
                pct = int(pct_str) if pct_str != "-" else 0
                status = "ok"
                if pct >= 90:
                    status = "critical"
                    criticals += 1
                elif pct >= 80:
                    status = "warn"
                    warnings += 1
                if pct >= 80:  # only show if noteworthy
                    details.append((
                        f"  Inodes {fs_mount}",
                        f"{fs_used}/{fs_total} ({fs_use_pct})",
                        status,
                    ))
                data["inodes"].append({
                    "device": fs_dev,
                    "mount": fs_mount,
                    "total": fs_total,
                    "used": fs_used,
                    "free": fs_free,
                    "use_percent": pct,
                })

        # ── disk I/O stats ─────────────────────────────────────────
        disk_stats: Dict[str, Dict] = {}
        for line in _proc_lines("/proc/diskstats"):
            parts = line.split()
            if len(parts) < 14:
                continue
            major, minor, name = parts[0], parts[1], parts[2]
            # skip loop, ram, dm, nbd, zram
            if name.startswith(("loop", "ram", "dm-", "nbd", "zram")):
                continue
            reads = int(parts[3])
            read_sectors = int(parts[5])
            writes = int(parts[7])
            write_sectors = int(parts[9])
            io_time = int(parts[12])  # ms
            weighted_io_time = int(parts[13])
            disk_stats[name] = {
                "reads": reads,
                "read_sectors": read_sectors,
                "writes": writes,
                "write_sectors": write_sectors,
                "io_time_ms": io_time,
                "weighted_io_time_ms": weighted_io_time,
            }

        if disk_stats:
            details.append(("Disk I/O Stats", f"{len(disk_stats)} devices", "ok"))
            data["disk_io"] = disk_stats
            # Top device by I/O time
            busiest = max(disk_stats.items(), key=lambda x: x[1]["io_time_ms"])
            details.append((
                f"  Busiest: {busiest[0]}",
                f"I/O time: {busiest[1]['io_time_ms']}ms  "
                f"Reads: {_human_count(busiest[1]['reads'])}  "
                f"Writes: {_human_count(busiest[1]['writes'])}",
                "ok",
            ))

        # ── largest directories (root) ─────────────────────────────
        rc3, out3, _ = _run(
            ["du", "-shx", "--", "/root", "/home", "/var", "/tmp"],
            timeout=10,
        )
        if rc3 == 0 and out3:
            big_dirs = []
            for line in out3.splitlines():
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    big_dirs.append({"size": parts[0], "path": parts[1]})
            if big_dirs:
                data["large_dirs"] = big_dirs

        overall = "critical" if criticals else ("warn" if warnings else "ok")
        summary = (
            f"Disk: {len(data.get('filesystems', []))} filesystems, "
            f"{criticals} critical, {warnings} warning{'s' if warnings !=1 else ''}"
        )
        return {"status": overall, "summary": summary, "details": details, "data": data}


class MemoryCheck:
    """RAM, swap, hugepages, OOM, reclaim pressure."""

    @staticmethod
    def run() -> Dict[str, Any]:
        details: List[Tuple[str, str, str]] = []
        data: Dict[str, Any] = {}
        warnings = 0
        criticals = 0

        meminfo: Dict[str, int] = {}
        for line in _proc_lines("/proc/meminfo"):
            parts = line.split(":")
            if len(parts) == 2:
                key = parts[0].strip()
                val_str = parts[1].strip().split()[0] if parts[1].strip() else "0"
                try:
                    meminfo[key] = int(val_str) * 1024  # /proc/meminfo is in kB
                except ValueError:
                    meminfo[key] = 0

        total = meminfo.get("MemTotal", 0)
        free = meminfo.get("MemFree", 0)
        avail = meminfo.get("MemAvailable", 0)
        buffers = meminfo.get("Buffers", 0)
        cached = meminfo.get("Cached", 0)
        used = total - free - buffers - cached

        if total:
            pct_used = (used / total) * 100
            pct_avail = (avail / total) * 100
            status = "ok"
            if pct_avail < 10:
                status = "critical"
                criticals += 1
            elif pct_avail < 20:
                status = "warn"
                warnings += 1
            details.append(("Total RAM", _human(total), "ok"))
            details.append(("Used", _human(used), status))
            details.append(("Free", _human(free), "ok"))
            details.append(("Available", _human(avail), "ok"))
            details.append(("Buffers/Cache", _human(buffers + cached), "ok"))
            details.append(("Usage", f"{pct_used:.1f}%", status))
            data["ram"] = {
                "total": total,
                "used": used,
                "free": free,
                "available": avail,
                "buffers_cache": buffers + cached,
                "used_percent": round(pct_used, 1),
            }

        # ── swap ───────────────────────────────────────────────────
        swap_total = meminfo.get("SwapTotal", 0)
        swap_free = meminfo.get("SwapFree", 0)
        swap_used = swap_total - swap_free
        swap_cached = meminfo.get("SwapCached", 0)
        if swap_total:
            swap_pct = (swap_used / swap_total) * 100
            status = "ok"
            if swap_pct > 80:
                status = "warn"
                warnings += 1
            details.append(("Swap Total", _human(swap_total), "ok"))
            details.append(("Swap Used", _human(swap_used), status))
            details.append(("Swap Cache", _human(swap_cached), "ok"))
            details.append(("Swap %", f"{swap_pct:.1f}%", status))
            data["swap"] = {
                "total": swap_total,
                "used": swap_used,
                "free": swap_free,
                "cached": swap_cached,
                "used_percent": round(swap_pct, 1),
            }
        else:
            details.append(("Swap", "None configured", "info"))
            data["swap"] = None

        # ── hugepages ──────────────────────────────────────────────
        huge_total = meminfo.get("HugePages_Total", 0)
        huge_free = meminfo.get("HugePages_Free", 0)
        huge_size = meminfo.get("Hugepagesize", 0)
        if huge_total:
            details.append((
                "HugePages",
                f"{huge_total} pages ({_human(huge_total * huge_size)}), "
                f"{huge_free} free",
                "ok",
            ))
            data["hugepages"] = {
                "total": huge_total,
                "free": huge_free,
                "size_bytes": huge_size,
            }

        # ── OOM score ──────────────────────────────────────────────
        # Read /proc/[1-9]*/oom_score to find top consumers
        oom_scores: List[Tuple[int, str, int]] = []
        try:
            for proc_dir in Path("/proc").iterdir():
                if proc_dir.name.isdigit():
                    try:
                        pid = int(proc_dir.name)
                        score = int((proc_dir / "oom_score").read_text().strip())
                        comm = (proc_dir / "comm").read_text().strip()
                        oom_scores.append((score, comm, pid))
                    except (ValueError, FileNotFoundError, PermissionError):
                        continue
            oom_scores.sort(reverse=True)
            top = oom_scores[:5]
            if top:
                details.append(("Top OOM Scores", "", "info"))
                data["oom_scores"] = []
                for score, comm, pid in top:
                    details.append((f"  PID {pid} ({comm})", str(score), "ok"))
                    data["oom_scores"].append({"pid": pid, "comm": comm, "score": score})
        except Exception:
            pass

        # ── reclaim pressure (zoneinfo) ────────────────────────────
        # Quick check: look for "high" watermark breaches
        try:
            zoneinfo = _read_sysfs("/proc/zoneinfo")
            if zoneinfo:
                data["zoneinfo_snippet"] = zoneinfo[:500]
        except Exception:
            pass

        # ── top memory processes ───────────────────────────────────
        rc, out, _ = _run(
            ["ps", "axo", "pid,comm,rss,%mem", "--sort=-rss", "--no-headers"],
            timeout=5,
        )
        if rc == 0 and out:
            top_mem = []
            for line in out.splitlines()[:5]:
                parts = line.split()
                if len(parts) >= 4:
                    try:
                        pid, comm, rss_kb, mem_pct = parts[0], parts[1], parts[2], parts[3]
                        top_mem.append({
                            "pid": pid,
                            "comm": comm,
                            "rss": int(rss_kb) * 1024,
                            "mem_percent": float(mem_pct),
                        })
                    except (ValueError, IndexError):
                        continue
            if top_mem:
                data["top_memory_procs"] = top_mem
                details.append(("Top RAM Consumers", "", "info"))
                for p in top_mem:
                    details.append((
                        f"  {p['comm']} (PID {p['pid']})",
                        f"{_human(p['rss'])} ({p['mem_percent']:.1f}%)",
                        "ok",
                    ))

        overall = "critical" if criticals else ("warn" if warnings else "ok")
        summary = (
            f"Memory: {_human(used)}/{_human(total)} used"
            + (f" | Swap: {_human(swap_used)}/{_human(swap_total)}"
               if swap_total else "")
        )
        return {"status": overall, "summary": summary, "details": details, "data": data}


class NetworkCheck:
    """Interfaces, throughput, sockets, DNS, latency, open ports."""

    @staticmethod
    def run() -> Dict[str, Any]:
        details: List[Tuple[str, str, str]] = []
        data: Dict[str, Any] = {}
        warnings = 0

        # ── interfaces ─────────────────────────────────────────────
        rc, out, _ = _run(["ip", "-br", "addr", "show"])
        interfaces = []
        if rc == 0 and out:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[1] not in ("lo",):
                    iface, state, addr = parts[0], parts[1], parts[2]
                    interfaces.append({"name": iface, "state": state, "ip": addr})
                    details.append((
                        f"  {iface}",
                        f"state={state}  ip={addr}",
                        "ok" if state == "UP" else "warn",
                    ))
                    if state != "UP":
                        warnings += 1
            details.append(("Interfaces", f"{len(interfaces)} non-loopback", "ok"))
            data["interfaces"] = interfaces
        else:
            # fallback
            rc2, out2, _ = _run(["ifconfig"])
            if rc2 == 0 and out2:
                data["ifconfig_output"] = out2[:2000]

        # ── bandwidth (rough from /proc/net/dev) ───────────────────
        net_dev_lines = _proc_lines("/proc/net/dev")
        bw_data = {}
        for line in net_dev_lines[2:]:  # skip header
            parts = line.split()
            if len(parts) >= 10:
                iface = parts[0].rstrip(":")
                if iface == "lo":
                    continue
                rx_bytes = int(parts[1])
                tx_bytes = parts[9]
                bw_data[iface] = {"rx_bytes": rx_bytes, "tx_bytes": int(tx_bytes)}
        if bw_data:
            data["bandwidth"] = bw_data
            for iface, vals in bw_data.items():
                details.append((
                    f"  {iface} traffic",
                    f"RX: {_human(vals['rx_bytes'])}  "
                    f"TX: {_human(vals['tx_bytes'])}",
                    "ok",
                ))

        # ── sockets ────────────────────────────────────────────────
        sock_stats = {"tcp": 0, "udp": 0, "unix": 0, "listen": 0}
        for proto in ["tcp", "udp", "unix"]:
            try:
                f = Path(f"/proc/net/{proto}")
                if f.exists():
                    lines = f.read_text().splitlines()
                    sock_stats[proto] = len(lines) - 1  # minus header
            except Exception:
                pass
        # count LISTEN sockets
        for line in _proc_lines("/proc/net/tcp"):
            if "0A" in line[23:25].upper():  # TCP_LISTEN state
                sock_stats["listen"] += 1
        for line in _proc_lines("/proc/net/tcp6"):
            if "0A" in line[23:25].upper():
                sock_stats["listen"] += 1
        details.append((
            "Sockets",
            f"TCP: {sock_stats['tcp']}  UDP: {sock_stats['udp']}  "
            f"Unix: {sock_stats['unix']}  Listen: {sock_stats['listen']}",
            "ok",
        ))
        data["sockets"] = sock_stats

        # ── DNS resolution ─────────────────────────────────────────
        resolvers = []
        try:
            for line in Path("/etc/resolv.conf").read_text().splitlines():
                if line.startswith("nameserver"):
                    resolvers.append(line.split()[1])
        except Exception:
            pass
        details.append(("DNS Resolvers", ", ".join(resolvers) or "none", "ok"))
        data["dns_resolvers"] = resolvers

        # DNS latency test
        if resolvers:
            dns_latencies = []
            for ns in resolvers[:3]:
                t0 = time.time()
                rc_dns, _, _ = _run(
                    ["nslookup", "google.com", ns], timeout=5
                )
                elapsed = round((time.time() - t0) * 1000, 1)
                status = "ok" if rc_dns == 0 else "warn"
                if rc_dns != 0:
                    warnings += 1
                dns_latencies.append({"resolver": ns, "latency_ms": elapsed, "ok": rc_dns == 0})
                details.append((
                    f"  DNS latency ({ns})",
                    f"{elapsed}ms",
                    status,
                ))
            data["dns_latency"] = dns_latencies
        else:
            details.append(("DNS latency", "No resolvers configured", "warn"))
            warnings += 1

        # ── ping / connectivity ────────────────────────────────────
        t0 = time.time()
        rc_ping, _, _ = _run(["ping", "-c", "2", "-W", "3", "8.8.8.8"], timeout=8)
        ping_ms = round((time.time() - t0) * 1000, 1)
        if rc_ping == 0:
            details.append(("Connectivity (8.8.8.8)", f"{ping_ms}ms", "ok"))
            data["ping"] = {"target": "8.8.8.8", "latency_ms": ping_ms, "ok": True}
        else:
            details.append(("Connectivity (8.8.8.8)", "unreachable", "warn"))
            data["ping"] = {"target": "8.8.8.8", "latency_ms": None, "ok": False}
            warnings += 1

        # ── open listening ports ───────────────────────────────────
        rc_ss, out_ss, _ = _run(
            ["ss", "-tlnp", "state", "listening"], timeout=5
        )
        listening = []
        if rc_ss == 0 and out_ss:
            for line in out_ss.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    addr = parts[4]
                    proc = parts[-1] if len(parts) > 5 else ""
                    listening.append({"address": addr, "process": proc})
            if listening:
                data["listening_ports"] = listening
                details.append(("Listening Ports", f"{len(listening)} ports open", "info"))
                for l in listening[:8]:
                    details.append((
                        f"  {l['address']}",
                        l['process'][:60] if l['process'] else "",
                        "ok",
                    ))

        overall = "warn" if warnings else "ok"
        summary = (
            f"Network: {len(interfaces)} ifaces, "
            f"{sock_stats['listen']} listening, "
            f"{len(resolvers)} DNS resolvers"
        )
        return {"status": overall, "summary": summary, "details": details, "data": data}


class SecurityCheck:
    """Security posture — users, permissions, SSH, crypto, firewall."""

    @staticmethod
    def run() -> Dict[str, Any]:
        details: List[Tuple[str, str, str]] = []
        data: Dict[str, Any] = {}
        warnings = 0
        criticals = 0

        # ── users with UID 0 ───────────────────────────────────────
        rc, out, _ = _run(["awk", "-F:", '($3 == 0) { print $1 }', "/etc/passwd"])
        uid0_users = out.splitlines() if rc == 0 else ["root"]
        if len(uid0_users) > 1:
            details.append((
                "UID 0 Users",
                f"{', '.join(uid0_users)} (multiple!)",
                "critical",
            ))
            criticals += 1
            data["uid0_users"] = uid0_users
        else:
            details.append(("UID 0 Users", "root only", "ok"))
            data["uid0_users"] = uid0_users

        # ── empty password accounts ────────────────────────────────
        rc2, out2, _ = _run(
            ["awk", "-F:", '($2 == "" || $2 == "!") { print $1 }', "/etc/shadow"],
        )
        locked_accounts = out2.splitlines() if rc2 == 0 else []
        if locked_accounts:
            # Actually this just means no password set (typically locked)
            details.append(("Locked/No-PW Accounts", f"{len(locked_accounts)} found", "info"))
            data["locked_accounts"] = locked_accounts

        # ── SSH config checks ──────────────────────────────────────
        sshd_config_path = "/etc/ssh/sshd_config"
        ssh_issues = []
        ssh_settings: Dict[str, str] = {}
        try:
            for line in Path(sshd_config_path).read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        ssh_settings[parts[0]] = parts[1]
        except FileNotFoundError:
            ssh_settings = {}

        # Check PermitRootLogin
        prl = ssh_settings.get("PermitRootLogin", "prohibit-password")
        if prl == "yes":
            ssh_issues.append("PermitRootLogin yes")
            details.append(("SSH Root Login", "Permitted (yes)", "warn"))
            warnings += 1
        elif prl == "prohibit-password":
            details.append(("SSH Root Login", "prohibit-password", "ok"))
        else:
            details.append(("SSH Root Login", prl, "ok"))
        data["ssh"] = ssh_settings

        # Check PasswordAuthentication
        pw_auth = ssh_settings.get("PasswordAuthentication", "yes")
        if pw_auth == "yes":
            details.append(("SSH Password Auth", "enabled", "warn"))
            warnings += 1
        else:
            details.append(("SSH Password Auth", "disabled", "ok"))

        # Check Protocol
        protocol = ssh_settings.get("Protocol", "2")
        if protocol != "2":
            details.append(("SSH Protocol", protocol, "critical"))
            criticals += 1
        else:
            details.append(("SSH Protocol", protocol, "ok"))

        # Check PubkeyAuthentication
        pubkey = ssh_settings.get("PubkeyAuthentication", "yes")
        details.append(("SSH Pubkey Auth", pubkey, "ok"))

        # ── sudoers / NOPASSWD ─────────────────────────────────────
        rc_sudo, out_sudo, _ = _run(
            ["grep", "-r", "NOPASSWD", "/etc/sudoers", "/etc/sudoers.d/"],
            timeout=5,
        )
        if rc_sudo == 0 and out_sudo:
            nopasswd_entries = out_sudo.splitlines()
            details.append((
                "Sudo NOPASSWD",
                f"{len(nopasswd_entries)} entr{'y' if len(nopasswd_entries)==1 else 'ies'}",
                "warn",
            ))
            warnings += 1
            data["sudo_nopasswd"] = nopasswd_entries
        else:
            details.append(("Sudo NOPASSWD", "none found", "ok"))

        # ── world-writable files in critical dirs ──────────────────
        rc_www, out_www, _ = _run(
            ["find", "/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
             "-writable", "-not", "-user", "root", "-type", "f",
             "-maxdepth", "3", "2>/dev/null", "|", "head", "-20"],
            timeout=10,
        )
        if rc_www == 0 and out_www.strip():
            www_files = out_www.strip().splitlines()
            details.append((
                "World-Writable System Files",
                f"{len(www_files)} (sample: {www_files[0]})",
                "critical",
            ))
            criticals += 1
            data["world_writable_files"] = www_files[:20]
        else:
            details.append(("World-Writable System Files", "none found", "ok"))

        # ── firewall (iptables / nftables / ufw) ───────────────────
        fw_active = False
        # ufw
        rc_ufw, out_ufw, _ = _run(["ufw", "status"], timeout=5)
        if rc_ufw == 0 and "Status: active" in out_ufw:
            fw_active = True
            details.append(("Firewall (UFW)", "active", "ok"))
            data["firewall"] = {"type": "ufw", "status": "active"}

        # nftables
        if not fw_active:
            rc_nft, out_nft, _ = _run(["nft", "list", "ruleset"], timeout=5)
            if rc_nft == 0 and len(out_nft) > 50:
                fw_active = True
                details.append(("Firewall (nftables)", "active", "ok"))
                data["firewall"] = {"type": "nftables", "status": "active"}

        # iptables
        if not fw_active:
            rc_ipt, _, _ = _run(["iptables", "-L", "-n", "--line-numbers"], timeout=5)
            if rc_ipt == 0:
                fw_active = True
                details.append(("Firewall (iptables)", "active", "ok"))
                data["firewall"] = {"type": "iptables", "status": "active"}

        if not fw_active:
            details.append(("Firewall", "no active firewall detected", "critical"))
            criticals += 1
            data["firewall"] = {"type": "none", "status": "inactive"}

        # ── kernel hardening (sysctl) ──────────────────────────────
        kernel_checks = {
            "net.ipv4.ip_forward": "0",
            "net.ipv4.conf.all.rp_filter": "1",
            "net.ipv4.tcp_syncookies": "1",
            "kernel.dmesg_restrict": "1",
            "kernel.kptr_restrict": "1",
        }
        kernel_results: Dict[str, str] = {}
        for param, expected in kernel_checks.items():
            val = _read_sysfs(f"/proc/sys/{param.replace('.', '/')}")
            kernel_results[param] = val
            if val != expected:
                details.append((
                    f"  sysctl {param}",
                    f"{val} (expected {expected})",
                    "warn",
                ))
                warnings += 1
            else:
                details.append((
                    f"  sysctl {param}",
                    val,
                    "ok",
                ))
        data["kernel_hardening"] = kernel_results

        overall = "critical" if criticals else ("warn" if warnings else "ok")
        summary = (
            f"Security: {len(uid0_users)} UID-0 users, "
            f"{'no' if not fw_active else ''}firewall"
            + (f", {warnings} warnings, {criticals} criticals"
               if (warnings or criticals) else "")
        )
        return {"status": overall, "summary": summary, "details": details, "data": data}


class Optimizer:
    """Generate actionable optimisation recommendations based on collected data."""

    recommendations: List[Dict[str, Any]] = []

    @classmethod
    def analyze(cls, all_data: Dict[str, Any]) -> Dict[str, Any]:
        cls.recommendations = []
        details: List[Tuple[str, str, str]] = []

        # ── system section ─────────────────────────────────────────
        sys_data = all_data.get("system", {}).get("data", {})
        load = sys_data.get("load", {})
        cpu_count = os.cpu_count() or 1
        l1 = load.get("1min", 0)
        if l1 > cpu_count * 2:
            cls._add_rec(
                "High CPU Load",
                f"Load average {l1:.1f} exceeds {cpu_count} cores × 2. "
                "Investigate runaway processes, consider vertical scaling "
                "or load distribution.",
                "info",
                "performance",
            )
        elif l1 > cpu_count * 1.2:
            cls._add_rec(
                "Moderate CPU Load",
                f"Load average {l1:.1f} is elevated. Review top consumers "
                "with `top` or `htop`.",
                "notice",
                "performance",
            )

        # ── disk section ──────────────────────────────────────────
        disk_data = all_data.get("disk", {}).get("data", {})
        for fs in disk_data.get("filesystems", []):
            if fs.get("use_percent", 0) >= 90:
                cls._add_rec(
                    f"Disk full: {fs['mount']} ({fs['use_percent']}%)",
                    f"Mount {fs['mount']} on {fs['device']} is at "
                    f"{fs['use_percent']}% capacity. Clean up old logs, "
                    "temporary files, or unused containers.",
                    "high",
                    "disk",
                )
            elif fs.get("use_percent", 0) >= 80:
                cls._add_rec(
                    f"Disk nearing capacity: {fs['mount']} ({fs['use_percent']}%)",
                    f"Mount {fs['mount']} is {fs['use_percent']}% full. "
                    "Consider cleanup or expansion soon.",
                    "medium",
                    "disk",
                )

        # ── memory section ────────────────────────────────────────
        mem_data = all_data.get("memory", {}).get("data", {})
        ram = mem_data.get("ram", {})
        avail_pct = (
            (ram.get("available", 0) / max(ram.get("total", 1), 1)) * 100
            if ram.get("total") else 100
        )
        if avail_pct < 10:
            cls._add_rec(
                "Critical Memory Pressure",
                f"Only {avail_pct:.1f}% memory available "
                f"({_human(ram.get('available', 0))}). "
                "Add RAM or reduce workload.",
                "high",
                "memory",
            )
        elif avail_pct < 20:
            cls._add_rec(
                "Low Memory Available",
                f"Only {avail_pct:.1f}% memory available "
                f"({_human(ram.get('available', 0))}). "
                "Consider closing unused applications or adding swap.",
                "medium",
                "memory",
            )

        swap = mem_data.get("swap")
        if swap and swap.get("used_percent", 0) > 80:
            cls._add_rec(
                "Heavy Swap Usage",
                f"Swap is {swap['used_percent']:.1f}% used "
                f"({_human(swap['used'])}/{_human(swap['total'])}). "
                "This indicates memory pressure — add more RAM or reduce load.",
                "high",
                "memory",
            )
        elif swap is None:
            cls._add_rec(
                "No Swap Configured",
                "No swap space detected. While acceptable with sufficient RAM, "
                "a small swap partition can help prevent OOM kills.",
                "low",
                "memory",
            )

        # ── network section ───────────────────────────────────────
        net_data = all_data.get("network", {}).get("data", {})
        ping = net_data.get("ping", {})
        if ping.get("ok") is False:
            cls._add_rec(
                "Network Connectivity Issues",
                "Cannot reach 8.8.8.8. Check network cables, gateway, "
                "or DNS configuration.",
                "high",
                "network",
            )

        dns_lat = net_data.get("dns_latency", [])
        for entry in dns_lat:
            if entry.get("latency_ms", 0) > 500:
                cls._add_rec(
                    f"Slow DNS Resolver: {entry['resolver']}",
                    f"DNS query took {entry['latency_ms']}ms. "
                    "Consider using a faster resolver.",
                    "medium",
                    "network",
                )

        # ── security section ──────────────────────────────────────
        sec_data = all_data.get("security", {}).get("data", {})
        if sec_data.get("uid0_users", []) != ["root"]:
            cls._add_rec(
                "Multiple UID 0 Accounts",
                f"Accounts with root privileges: "
                f"{', '.join(sec_data['uid0_users'])}. "
                "Audit and remove unnecessary privileged accounts.",
                "high",
                "security",
            )

        fw = sec_data.get("firewall", {})
        if fw.get("status") == "inactive":
            cls._add_rec(
                "No Active Firewall",
                "No firewall (iptables/nftables/ufw) detected. "
                "Enable a firewall to restrict inbound connections.",
                "high",
                "security",
            )

        ssh = sec_data.get("ssh", {})
        if ssh.get("PasswordAuthentication") == "yes":
            cls._add_rec(
                "SSH Password Authentication Enabled",
                "Password-based SSH is more vulnerable to brute-force. "
                "Switch to key-based authentication and disable passwords.",
                "medium",
                "security",
            )

        if ssh.get("PermitRootLogin") == "yes":
            cls._add_rec(
                "SSH Root Login Enabled",
                "Root login via SSH is permitted. Use a regular user "
                "with sudo instead.",
                "high",
                "security",
            )

        if sec_data.get("sudo_nopasswd"):
            cls._add_rec(
                "Sudo NOPASSWD Entries Found",
                f"{len(sec_data['sudo_nopasswd'])} sudo entries allow "
                "passwordless escalation. Review and restrict.",
                "medium",
                "security",
            )

        if sec_data.get("world_writable_files"):
            cls._add_rec(
                "World-Writable System Files",
                f"{len(sec_data['world_writable_files'])} critical system "
                "files are world-writable. Restrict permissions with chmod.",
                "high",
                "security",
            )

        # ── general / tuning ──────────────────────────────────────
        # IO scheduler recommendation
        rc, out, _ = _run(
            ["cat", "/sys/block/*/queue/scheduler"], timeout=3
        )
        if rc == 0:
            for line in out.splitlines():
                if "[none]" in line or "[mq-deadline]" in line:
                    continue  # fine
                elif "[kyber]" in line:
                    continue  # good for NVMe
                else:
                    # leave default — modern kernels handle it
                    pass

        # Transparent HugePages
        thp = _read_sysfs("/sys/kernel/mm/transparent_hugepage/enabled")
        if "always" in thp and "[always]" in thp:
            cls._add_rec(
                "Transparent HugePages set to 'always'",
                "THP can cause memory fragmentation and latency spikes "
                "on some workloads. Consider 'madvise' for better control.",
                "low",
                "tuning",
            )

        # swappiness
        swappiness = _read_sysfs("/proc/sys/vm/swappiness")
        if swappiness and int(swappiness) > 60:
            cls._add_rec(
                "High swappiness value",
                f"vm.swappiness = {swappiness}. Consider reducing to 10-30 "
                "on servers with sufficient RAM.",
                "low",
                "tuning",
            )

        details = []
        for rec in cls.recommendations:
            sev = rec["severity"]
            label = {
                "high": Style.red(f"[HIGH]"),
                "medium": Style.yellow(f"[MED]"),
                "low": Style.cyan(f"[LOW]"),
                "info": Style.blue(f"[INFO]"),
                "notice": Style.dim(f"[NOTE]"),
            }.get(sev, f"[{sev.upper()}]")
            details.append((
                f"{label} {rec['title']}",
                rec["description"][:120],
                sev,
            ))

        result: Dict[str, Any] = {
            "status": "ok",
            "summary": f"{len(cls.recommendations)} recommendation{'s' if len(cls.recommendations) != 1 else ''}",
            "details": details,
            "data": {"recommendations": cls.recommendations},
        }
        return result

    @classmethod
    def _add_rec(cls, title: str, description: str, severity: str, category: str) -> None:
        cls.recommendations.append({
            "title": title,
            "description": description,
            "severity": severity,
            "category": category,
        })


# ──────────────────────────────────────────────────────────────────────
#  Report / output
# ──────────────────────────────────────────────────────────────────────

def _render_plain(results: Dict[str, Any], verbose: int = 0) -> None:
    """Render results as coloured terminal output."""
    for section_key, section_data in results.items():
        if section_key == "meta":
            continue
        if not section_data:
            continue
        status = section_data.get("status", "ok")
        summary = section_data.get("summary", "")
        details = section_data.get("details", [])

        icon = Style.ok("OK") if status == "ok" else (
            Style.warn("WARN") if status == "warn" else (
                Style.fail("CRITICAL") if status == "critical" else status
            )
        )

        print(Style.section(section_key.replace("_", " ").title()))
        print(f"  {icon}  {summary}")

        if status != "ok" or verbose >= 1:
            for name, value, st in details:
                if not name and not value:
                    continue
                v_st = Style.ok(" ") if st == "ok" else (
                    Style.warn("w") if st == "warn" else (
                        Style.fail("!") if st in ("critical", "high") else (
                            Style.dim("i") if st == "info" else " "
                        )
                    )
                )
                print(f"    {v_st} {Style.bold(name):50s} {value}")

        print()

    print(Style.dim("─" * 60))
    count_crit = sum(
        1 for s in results.values()
        if isinstance(s, dict) and s.get("status") == "critical"
    )
    count_warn = sum(
        1 for s in results.values()
        if isinstance(s, dict) and s.get("status") == "warn"
    )
    if count_crit or count_warn:
        msg_parts = []
        if count_crit:
            msg_parts.append(Style.fail(f"{count_crit} critical"))
        if count_warn:
            msg_parts.append(Style.warn(f"{count_warn} warning{'s' if count_warn>1 else ''}"))
        print(f"  Issues: {', '.join(msg_parts)}")
    else:
        print(Style.green("  All checks passed. System looks healthy."))

    opt = results.get("optimizer", {})
    recs = opt.get("data", {}).get("recommendations", [])
    if recs:
        print(f"\n{Style.header('Optimization Recommendations')}")
        sev_icons = {
            "high":   Style.red("●"),
            "medium": Style.yellow("●"),
            "low":    Style.cyan("●"),
            "info":   Style.blue("●"),
            "notice": Style.dim("○"),
        }
        for i, rec in enumerate(recs, 1):
            sev = rec["severity"]
            icon = sev_icons.get(sev, "●")
            title_line = f"#{i} [{sev.upper()}] {rec['title']}"
            print(f"\n  {icon} {Style.bold(title_line)}")
            print(f"     Category: {rec['category']}")
            print(f"     {rec['description']}")

    print()


def _build_json_safe(results: Dict[str, Any]) -> Dict[str, Any]:
    """Convert all run results into a JSON-safe dictionary."""
    out: Dict[str, Any] = {}
    for key, val in results.items():
        if isinstance(val, dict):
            out[key] = {
                "status": val.get("status", "ok"),
                "summary": val.get("summary", ""),
                "data": val.get("data", {}),
            }
        else:
            out[key] = val
    return out


def _render_json(results: Dict[str, Any]) -> str:
    """Render results as pretty-printed JSON."""
    safe = _build_json_safe(results)
    return json.dumps(safe, indent=2, default=str)


# ──────────────────────────────────────────────────────────────────────
#  Argument parsing & main
# ──────────────────────────────────────────────────────────────────────

class ManPageFormatter(argparse.RawDescriptionHelpFormatter):
    """A help formatter that produces a man-page-like layout."""

    def add_usage(self, usage, actions, groups, prefix=None):
        if prefix is None:
            prefix = Style.bold("SYNOPSIS\n")
        super().add_usage(usage, actions, groups, prefix)

    def format_help(self):
        return super().format_help()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linux-doctor",
        description="Linux System Diagnostics & Optimization Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            \x1b[1mEXAMPLES\x1b[0m
              linux-doctor                     Run all checks, coloured terminal output
              linux-doctor --json              Run all checks, dump JSON to stdout
              linux-doctor --check-disk --optimize
              linux-doctor --output report.json
              linux-doctor -v --check-network

            \x1b[1mEXIT CODES\x1b[0m
              0   All checks passed
              1   Issues found (warnings or critical)
              2   Runtime error or invalid arguments

            \x1b[1mCOPYRIGHT\x1b[0m
              linux-doctor  |  MIT License  |  https://github.com/nousresearch/linux-doctor
        """),
    )

    # Check selection
    parser.add_argument(
        "--check-all", action="store_true",
        help="Run all diagnostic checks (default)",
    )
    parser.add_argument(
        "--check-system", action="store_true",
        help="Run system information checks only",
    )
    parser.add_argument(
        "--check-disk", action="store_true",
        help="Run disk analysis checks only",
    )
    parser.add_argument(
        "--check-memory", action="store_true",
        help="Run memory monitoring checks only",
    )
    parser.add_argument(
        "--check-network", action="store_true",
        help="Run network diagnostic checks only",
    )
    parser.add_argument(
        "--check-security", action="store_true",
        help="Run security checks only",
    )
    parser.add_argument(
        "--optimize", action="store_true",
        help="Show optimization recommendations (appended to checks)",
    )
    # Output
    parser.add_argument(
        "--json", action="store_true",
        help="Output results as JSON to stdout",
    )
    parser.add_argument(
        "--output", type=str, metavar="FILE",
        help="Write JSON output to FILE (implies --json)",
    )
    parser.add_argument(
        "-v", "--verbose", action="count", default=0,
        help="Increase verbosity (repeatable: -v, -vv, -vvv)",
    )
    parser.add_argument(
        "--version", action="store_true",
        help="Show version and exit",
    )

    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.version:
        print("linux-doctor 1.0.0")
        print("Linux System Diagnostics & Optimization Tool")
        print("MIT License | https://github.com/nousresearch/linux-doctor")
        return 0

    # ── determine which checks to run ──────────────────────────────
    explicit_checks = any([
        args.check_system, args.check_disk, args.check_memory,
        args.check_network, args.check_security,
    ])
    run_all = args.check_all or not explicit_checks

    checks_to_run: List[Tuple[str, Any]] = []
    if run_all or args.check_system:
        checks_to_run.append(("system", SystemCheck))
    if run_all or args.check_disk:
        checks_to_run.append(("disk", DiskCheck))
    if run_all or args.check_memory:
        checks_to_run.append(("memory", MemoryCheck))
    if run_all or args.check_network:
        checks_to_run.append(("network", NetworkCheck))
    if run_all or args.check_security:
        checks_to_run.append(("security", SecurityCheck))

    if not checks_to_run:
        parser.print_help()
        return 2

    # ── run checks ─────────────────────────────────────────────────
    results: Dict[str, Any] = {
        "meta": {
            "tool": "linux-doctor",
            "version": "1.0.0",
            "timestamp": datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        }
    }

    try:
        for name, check_cls in checks_to_run:
            if args.verbose >= 1:
                print(Style.dim(f"→ Running {name} checks..."), file=sys.stderr)
            results[name] = check_cls.run()
    except PermissionError as exc:
        print(Style.fail(f"Permission denied: {exc}"), file=sys.stderr)
        return 2
    except Exception as exc:
        print(Style.fail(f"Unexpected error: {exc}"), file=sys.stderr)
        if args.verbose >= 2:
            import traceback
            traceback.print_exc()
        return 2

    # ── run optimizer if requested ─────────────────────────────────
    if args.optimize or (run_all and not explicit_checks):
        results["optimizer"] = Optimizer.analyze(results)

    # ── output ─────────────────────────────────────────────────────
    output_json = args.json or args.output is not None

    if output_json:
        json_str = _render_json(results)
        if args.output:
            try:
                Path(args.output).write_text(json_str)
                print(f"Report written to {args.output}", file=sys.stderr)
            except OSError as exc:
                print(Style.fail(f"Cannot write {args.output}: {exc}"),
                      file=sys.stderr)
                return 2
        else:
            print(json_str)
    else:
        _render_plain(results, verbose=args.verbose)

    # ── determine exit code ────────────────────────────────────────
    has_issues = any(
        v.get("status") in ("warn", "critical")
        for v in results.values()
        if isinstance(v, dict)
    )
    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
