#!/usr/bin/env python3
import os
import subprocess


def get_load_1m() -> float:
    return os.getloadavg()[0]


def get_mem_pct() -> int | None:
    mem: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    key = parts[0].strip()
                    vals = parts[1].strip().split()
                    if vals and vals[0].isdigit():
                        mem[key] = int(vals[0])
    except OSError:
        return None

    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", 0)
    if total <= 0:
        return None
    return round(((total - avail) / total) * 100)


def get_failed_units() -> int:
    try:
        proc = subprocess.run(
            ["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 0

    return sum(1 for line in proc.stdout.splitlines() if line.strip())


def main() -> None:
    load1 = get_load_1m()
    mem_pct = get_mem_pct()
    failed = get_failed_units()

    mem_str = f"{mem_pct}%" if mem_pct is not None else "n/a"
    fail_tag = f"#[fg=red,bold]FAIL:{failed}#[default]" if failed > 0 else "FAIL:0"

    print(f"L:{load1:.2f} M:{mem_str} {fail_tag}", flush=True)


if __name__ == "__main__":
    main()
