#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp>=1.27,<2",
# ]
# ///

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("shepard")

mcp = FastMCP("shepard")

BASELINE_PATH = Path(__file__).resolve().parent / "baseline.md"

ALLOWED_HASH_ROOTS = [
    Path("/tmp").resolve(),
    Path("/var/tmp").resolve(),
    Path.home().resolve(),
]

ALLOWED_INSPECT_ROOTS = [
    Path("/tmp").resolve(),
    Path("/var/tmp").resolve(),
    Path("/var/log").resolve(),
    Path.home().resolve(),
]

ALLOWED_PRIORITIES = {
    "emerg": "0",
    "alert": "1",
    "crit": "2",
    "err": "3",
    "warning": "4",
    "warn": "4",
    "notice": "5",
    "info": "6",
    "debug": "7",
    "0": "0",
    "1": "1",
    "2": "2",
    "3": "3",
    "4": "4",
    "5": "5",
    "6": "6",
    "7": "7",
}


def _run_cmd(args: list[str], timeout: int = 5) -> tuple[int, str, str]:
    """Run a read-only Linux command safely without shell interpolation."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {' '.join(args)}"


def _is_path_in_roots(target: Path, roots: list[Path]) -> bool:
    """Resolve symlinks and verify target lies inside an allowed directory."""
    try:
        resolved = target.expanduser().resolve()
    except OSError:
        return False
    return any(
        resolved == root or root in resolved.parents for root in roots
    )


@mcp.tool()
def system_summary() -> dict[str, Any]:
    """Return Linux load average, uptime, memory usage, and root filesystem space."""
    load1, load5, load15 = os.getloadavg()
    _, uptime_out, _ = _run_cmd(["uptime", "-p"])
    _, df_out, _ = _run_cmd(["df", "-h", "/"])

    mem_info: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    key = parts[0].strip()
                    val_parts = parts[1].strip().split()
                    if val_parts and val_parts[0].isdigit():
                        mem_info[key] = int(val_parts[0])
    except OSError as exc:
        logger.warning("Failed reading /proc/meminfo: %s", exc)

    mem_total_kb = mem_info.get("MemTotal", 0)
    mem_avail_kb = mem_info.get("MemAvailable", 0)
    mem_used_pct = (
        round(((mem_total_kb - mem_avail_kb) / mem_total_kb) * 100, 1)
        if mem_total_kb > 0
        else None
    )

    return {
        "hostname": os.uname().nodename,
        "kernel": os.uname().release,
        "uptime": uptime_out or None,
        "load_average": {"1m": load1, "5m": load5, "15m": load15},
        "memory_used_percent": mem_used_pct,
        "memory_available_mb": round(mem_avail_kb / 1024, 1) if mem_avail_kb else None,
        "root_df": df_out,
    }


@mcp.tool()
def listening_sockets() -> dict[str, Any]:
    """List listening TCP and UDP sockets using ss."""
    rc, stdout, stderr = _run_cmd(["ss", "-tulnp"])
    if rc != 0:
        return {"ok": False, "error": stderr or f"ss exited with {rc}", "sockets": []}

    lines = stdout.splitlines()
    entries = []
    for line in lines[1:]:
        cols = line.split(None, 6)
        if len(cols) >= 5:
            entries.append(
                {
                    "proto": cols[0],
                    "state": cols[1],
                    "local_address": cols[4],
                    "peer_address": cols[5] if len(cols) > 5 else "",
                    "process": cols[6] if len(cols) > 6 else "",
                }
            )

    return {"ok": True, "count": len(entries), "sockets": entries}


@mcp.tool()
def recent_auth_events(lines: int = 40) -> dict[str, Any]:
    """Read recent authentication and sudo/sshd log lines via journalctl or auth.log."""
    bounded_lines = max(1, min(lines, 200))

    rc, stdout, stderr = _run_cmd(
        [
            "journalctl",
            "-u",
            "ssh",
            "-u",
            "sshd",
            "-u",
            "sudo",
            "-n",
            str(bounded_lines),
            "--no-pager",
        ]
    )
    if rc == 0 and stdout:
        log_lines = stdout.splitlines()
        return {
            "source": "journalctl",
            "line_count": len(log_lines),
            "entries": log_lines,
        }

    for candidate in ("/var/log/auth.log", "/var/log/secure"):
        path = Path(candidate)
        if path.is_file() and os.access(path, os.R_OK):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    tail = fh.readlines()[-bounded_lines:]
                return {
                    "source": candidate,
                    "line_count": len(tail),
                    "entries": [ln.rstrip("\n") for ln in tail],
                }
            except OSError as exc:
                logger.warning("Cannot read %s: %s", candidate, exc)

    return {
        "source": None,
        "line_count": 0,
        "entries": [],
        "note": stderr or "No accessible auth log or systemd journal permissions found.",
    }


@mcp.tool()
def triage_file(file_path: str) -> dict[str, Any]:
    """Compute SHA-256/SHA-1 hashes, size, and permissions for a local file under allowed paths."""
    path = Path(file_path)
    if not _is_path_in_roots(path, ALLOWED_HASH_ROOTS):
        return {
            "ok": False,
            "error": "Path outside allowed triage directories (/tmp, /var/tmp, or user home).",
        }

    resolved = path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        return {"ok": False, "error": f"File not found or not a regular file: {resolved}"}

    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    size = 0

    try:
        with open(resolved, "rb") as fh:
            while chunk := fh.read(65536):
                size += len(chunk)
                sha256.update(chunk)
                sha1.update(chunk)
    except OSError as exc:
        return {"ok": False, "error": f"Read error: {exc}"}

    stat = resolved.stat()
    return {
        "ok": True,
        "path": str(resolved),
        "size_bytes": size,
        "mode_octal": oct(stat.st_mode & 0o777),
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
    }


@mcp.tool()
def failed_systemd_units() -> dict[str, Any]:
    """List currently failed systemd units using systemctl."""
    rc, stdout, stderr = _run_cmd(
        ["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"]
    )
    if rc == 127:
        return {
            "ok": False,
            "error": stderr or "systemctl not found on this host.",
            "failed_count": 0,
            "units": [],
        }

    units = []
    for line in stdout.splitlines():
        cols = line.split(None, 4)
        if len(cols) >= 4:
            units.append(
                {
                    "unit": cols[0],
                    "load": cols[1],
                    "active": cols[2],
                    "sub": cols[3],
                    "description": cols[4] if len(cols) > 4 else "",
                }
            )

    if not units and rc != 0 and stderr:
        return {
            "ok": False,
            "error": stderr,
            "failed_count": 0,
            "units": [],
        }

    return {
        "ok": True,
        "failed_count": len(units),
        "units": units,
    }


@mcp.tool()
def query_journal(
    unit: str | None = None,
    priority: str | None = None,
    lines: int = 50,
    since: str | None = None,
) -> dict[str, Any]:
    """Query systemd journal entries with optional unit, priority/severity, time window, and line limit."""
    bounded_lines = max(1, min(lines, 250))
    cmd = ["journalctl", "-n", str(bounded_lines), "--no-pager", "--output=short-iso"]

    clean_unit = unit.strip() if unit else ""
    if clean_unit:
        if clean_unit.startswith("-") or any(ch.isspace() for ch in clean_unit):
            return {
                "ok": False,
                "error": "Invalid unit name.",
                "entries": [],
            }
        cmd.extend(["-u", clean_unit])

    mapped_priority: str | None = None
    if priority:
        key = priority.strip().lower()
        mapped_priority = ALLOWED_PRIORITIES.get(key)
        if not mapped_priority:
            return {
                "ok": False,
                "error": (
                    f"Unsupported priority '{priority}'. "
                    "Use emerg, alert, crit, err, warning, notice, info, debug, or 0-7."
                ),
                "entries": [],
            }
        cmd.extend(["-p", mapped_priority])

    clean_since = since.strip() if since else ""
    if clean_since:
        if clean_since.startswith("-") or "\n" in clean_since or "\r" in clean_since:
            return {
                "ok": False,
                "error": "Invalid 'since' timestamp or relative expression.",
                "entries": [],
            }
        cmd.extend(["--since", clean_since])

    rc, stdout, stderr = _run_cmd(cmd, timeout=8)
    if rc != 0 and not stdout:
        return {
            "ok": False,
            "error": stderr or f"journalctl exited with {rc}",
            "filters": {
                "unit": clean_unit or None,
                "priority": mapped_priority,
                "since": clean_since or None,
                "lines": bounded_lines,
            },
            "entries": [],
        }

    entries = stdout.splitlines() if stdout else []
    return {
        "ok": True,
        "filters": {
            "unit": clean_unit or None,
            "priority": mapped_priority,
            "since": clean_since or None,
            "lines": bounded_lines,
        },
        "count": len(entries),
        "entries": entries,
    }


@mcp.tool()
def baseline_drift_check(
    max_load_1m: float = 2.0,
    expected_local_ports: list[str] | None = None,
) -> dict[str, Any]:
    """Compare current 1m load average and listening sockets against baseline expectations."""
    expected_set = {p.strip() for p in (expected_local_ports or []) if p.strip()}
    load1 = os.getloadavg()[0]
    sockets_res = listening_sockets()

    unexpected_sockets: list[dict[str, str]] = []
    observed_ports: list[str] = []

    if sockets_res.get("ok"):
        for sock in sockets_res.get("sockets", []):
            local_addr = sock.get("local_address", "")
            port = local_addr.rsplit(":", 1)[-1] if ":" in local_addr else ""
            if port:
                observed_ports.append(port)
            if expected_set and port and port not in expected_set:
                unexpected_sockets.append(sock)

    load_drift = load1 > max_load_1m
    return {
        "ok": True,
        "load_1m": load1,
        "max_load_1m": max_load_1m,
        "load_drift": load_drift,
        "expected_ports": sorted(expected_set),
        "observed_ports": sorted(set(observed_ports)),
        "unexpected_socket_count": len(unexpected_sockets),
        "unexpected_sockets": unexpected_sockets,
    }


@mcp.tool()
def inspect_log_or_capture(
    file_path: str,
    max_lines: int = 80,
    keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Inspect a log file or pcap capture (via tcpdump -nn -r) and filter lines by keywords."""
    bounded_lines = max(1, min(max_lines, 300))
    path = Path(file_path)
    if not _is_path_in_roots(path, ALLOWED_INSPECT_ROOTS):
        return {
            "ok": False,
            "error": "Path outside allowed inspection roots (/tmp, /var/tmp, /var/log, or home).",
        }

    resolved = path.expanduser().resolve()
    if not resolved.is_file() or not os.access(resolved, os.R_OK):
        return {"ok": False, "error": f"File not readable or missing: {resolved}"}

    suffix = resolved.suffix.lower()
    if suffix in {".pcap", ".pcapng", ".cap"}:
        rc, stdout, stderr = _run_cmd(
            ["tcpdump", "-nn", "-r", str(resolved)], timeout=8
        )
        if rc != 0 and not stdout:
            return {
                "ok": False,
                "error": stderr or f"tcpdump failed with exit code {rc}",
            }
        raw_lines = stdout.splitlines()[-bounded_lines:]
        mode = "pcap_summary"
    else:
        try:
            with open(resolved, "r", encoding="utf-8", errors="replace") as fh:
                raw_lines = [ln.rstrip("\n") for ln in fh.readlines()[-bounded_lines:]]
        except OSError as exc:
            return {"ok": False, "error": f"Failed reading file: {exc}"}
        mode = "log_tail"

    clean_keywords = [k.strip() for k in (keywords or []) if k.strip()]
    matched_lines: list[str] = []
    if clean_keywords:
        pattern = re.compile("|".join(re.escape(k) for k in clean_keywords), re.IGNORECASE)
        matched_lines = [ln for ln in raw_lines if pattern.search(ln)]

    return {
        "ok": True,
        "mode": mode,
        "path": str(resolved),
        "sampled_line_count": len(raw_lines),
        "keywords": clean_keywords,
        "matched_count": len(matched_lines),
        "matched_lines": matched_lines if clean_keywords else [],
        "lines": raw_lines if not clean_keywords else [],
    }


@mcp.resource(
    "triage://baseline",
    name="Host Baseline Notes",
    description="Read-only operator notes describing expected host posture and triage scope.",
    mime_type="text/markdown",
)
def read_host_baseline() -> str:
    """Return static baseline notes for the local host."""
    try:
        return BASELINE_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return (
            "# Host Baseline Notes\n\n"
            "No baseline.md file found yet. Copy baseline.md.example to baseline.md "
            "beside server_shepard.py to document expected services, ports, and host posture."
        )
    except OSError as exc:
        logger.warning("Failed reading baseline.md: %s", exc)
        return f"Error reading baseline notes: {exc}"


@mcp.resource(
    "triage://allowed-paths",
    name="Allowed Triage Paths",
    description="Read-only list of filesystem roots permitted by triage_file.",
    mime_type="application/json",
)
def read_allowed_paths() -> str:
    """Return allowed filesystem roots for file hashing and triage."""
    payload = {
        "read_only": True,
        "allowed_hash_roots": [str(root) for root in ALLOWED_HASH_ROOTS],
        "allowed_inspect_roots": [str(root) for root in ALLOWED_INSPECT_ROOTS],
        "notes": "Paths resolve symlinks and reject targets outside allowed roots.",
    }
    return json.dumps(payload, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
