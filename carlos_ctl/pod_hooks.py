# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Rootless Quadlet hooks. Also run directly by the installed user units."""

import os
import stat
import subprocess
import sys
from pathlib import Path


def allow_waf(pending: Path, permit: Path) -> bool:
    """Ordinary starts need no permit. A pending release gets one live read."""
    try:
        owner = pending.stat().st_uid
    except FileNotFoundError:
        return True
    try:
        fd = os.open(permit, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            return stat.S_ISFIFO(info.st_mode) and info.st_uid == owner and os.read(fd, 1) == b"1"
        finally:
            os.close(fd)
    except OSError:
        return False


def cleanup_app(pod: str, runtime: Path) -> None:
    """Only remove the assembled copies once the app has left the pod."""
    # ExecStopPost also runs after failed stops. An unknown state must leave
    # both files alone. This hook always runs as the rootless service user.
    status = subprocess.run(["/usr/bin/podman", "pod", "exists", pod], check=False)
    if status.returncode == 0:
        state = subprocess.run(
            ["/usr/bin/podman", "pod", "inspect", pod, "--format", "{{.State}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if state.returncode or state.stdout.strip() not in {"Stopped", "Exited", "Dead"}:
            return
    elif status.returncode != 1:
        return
    for name in ("carlos-config/carlos.properties", "drugref-config/drugref2.properties"):
        (runtime / name).unlink(missing_ok=True)


if __name__ == "__main__":
    action, first, second = sys.argv[1:]
    if action == "waf-start":
        sys.exit(0 if allow_waf(Path(first), Path(second)) else 1)
    if action != "app-stopped":
        sys.exit(2)
    cleanup_app(first, Path(second))
