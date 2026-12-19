# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Recoverable release cutover. Only the ordinary play path can open the front door."""

import fcntl
import json
import os
import pwd
import re
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import yaml

from . import backup, dbops, edge, guard, lifecycle2, podspec, release, secrets, validate
from .config import Settings
from .runner import Runner
from .util import CtlError, atomic_write, chown_to_service_user, log

WRITES = {
    "install",
    "finish-install",
    "upgrade",
    "db-repair",
    "db-apply-settings",
    "db-baseline",
    "demo-data",
    "bootstrap-admin",
    "import-o19",
    "o19-preflight",
    "cds-import",
    "cds-export",
    "release-render",
}
READS = {"db-info", "db-validate", "config", "release-status", "clinical-check"}


@contextmanager
def release_lock(s: Settings, verb: str, args: List[str]) -> Iterator[None]:
    """Backup timers share a lock. Only database maintenance takes it exclusively."""
    scheduled = verb == "backup" and args[:1] != ["status"]
    maintenance = (
        verb in WRITES or verb in ("rollback", "rebuild") or (verb == "db-migrate" and not args)
    )
    if not (scheduled or maintenance) or not s.emr_home.is_dir():
        yield
        return
    descriptor = os.open(
        s.emr_home / ".release.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        try:
            mode = fcntl.LOCK_EX if maintenance else fcntl.LOCK_SH
            fcntl.flock(descriptor, mode | fcntl.LOCK_NB)
        except OSError:
            raise CtlError("backup or release maintenance in progress") from None
        if scheduled and location(s, "pending.json").exists() and args[:1] != ["restore"]:
            raise CtlError("release maintenance incomplete. Scheduled backups paused")
        yield
    finally:
        os.close(descriptor)


def location(s: Settings, name: str) -> Path:
    return s.emr_home / "container" / "guard" / name


def load(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise CtlError(f"missing {path.name}. Run carlos-ctl install first")
    state: Dict[str, Any] = json.loads(path.read_text())
    return state


def save(path: Path, state: Dict[str, Any]) -> None:
    # This directory is included in rootless restic backups. Only persist
    # non-secret release metadata and allow-listed flags, never import arguments.
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o644)


def identity() -> List[Any]:
    uid = int(os.environ.get("SUDO_UID", str(os.getuid())))
    user = pwd.getpwuid(uid).pw_name
    if os.environ.get("SUDO_USER", user) != user or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?", user
    ):
        raise CtlError("unverified operator identity")
    return [user, uid]


def private_dir(runner: Runner, name: str) -> Path:
    s = runner.settings
    path = s.data_dir / name
    if not path.exists():
        path.mkdir(mode=0o700)
        if not chown_to_service_user(path, s.service_user):
            raise CtlError(f"could not provision {name}")
    if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o007:
        raise CtlError(f"expected private {name} directory")
    return path


def effective(s: Settings) -> str:
    text = s.properties_file.read_text(encoding="latin1")
    fragment = s.run_secrets_dir / "carlos-db.properties"
    if "__SEALED__" in text:
        if not fragment.is_file():
            raise CtlError("render the sealed credentials before running this operation")
        # The packaged prop_get reads the first match, Java reads the last.
        secrets_text = fragment.read_text(encoding="latin1")
        lines = [line for line in text.splitlines() if not line.endswith("=__SEALED__")]
        text = "\n".join(lines) + "\n" + secrets_text
    return text


def helper(
    runner: Runner, state: Dict[str, Any], verb: str, args: Optional[List[str]] = None
) -> None:
    s = runner.settings
    request: Dict[str, Any] = {"verb": verb, "args": args or []}
    cmd = [
        "run",
        "--rm",
        "--pull=never",
        "-i",
        "--pod",
        s.app_pod,
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/etc/carlos-emr:rw,mode=0750",
        "--tmpfs",
        "/root:rw,mode=0700",
    ]
    if verb == "probe":
        request["token"] = (s.conf_dir / "renderer" / "prefix").read_text().strip()
    else:
        request.update(
            root=secrets.need_db_password(runner),
            database=dbops.require_db_identifier(s),
            province=release.province(s),
            properties=effective(s),
            demo=state.get("demo", False),
            snapshot=state.get("snapshot", ""),
        )
        directory = private_dir(runner, "release-state")
        cmd.extend(
            ["-v", f"{s.db_socket_dir}:/run/mysqld:ro", "-v", f"{directory}:/var/lib/carlos-emr"]
        )
        if verb in (
            "migrate",
            "demo-data",
            "cds-import",
            "cds-export",
            "import-o19",
            "o19-preflight",
        ):
            cmd.extend(
                [
                    "-v",
                    f"{s.document_store}:/var/lib/carlos-emr/CarlosDocument",
                    "-v",
                    f"{s.document_store}:/var/lib/CarlosDocument",
                ]
            )
        if verb in ("cds-import", "cds-export", "import-o19", "o19-preflight"):
            request["operator"] = identity()
            exchange = private_dir(runner, "exchange")
            cmd.extend(["-v", f"{exchange}:/exchange"])
    cmd.append(state["images"]["provisioner"])
    result = runner.podman_user(
        cmd, input_text=json.dumps(request), timeout=120 if verb == "probe" else None
    )
    if result.returncode:
        raise CtlError(f"{verb} failed in the release helper. Inspect its output before retrying")


def stop(runner: Runner, pod: str, unit: str) -> None:
    if (runner.settings.quadlet_dir() / f"{unit}.kube").is_file() and runner.systemd_running():
        runner.systemctl_user(["stop", unit + ".service"], check=True)
    status = runner.podman_user(["pod", "exists", pod], quiet=True).returncode
    if status == 0:
        runner.podman_user(["pod", "stop", "--time", "120", pod], check=True)
        runner.podman_user(["pod", "rm", pod], check=True)
    elif status != 1:
        raise CtlError(f"could not verify whether {pod} is running")


def wait_database(runner: Runner, timeout: float = 300) -> None:
    # MariaDB's entrypoint starts a socket-only temporary server, then sets
    # the root hash just before stopping it. Even a successful socket query
    # at that point can race shutdown. Wait for the final loopback listener.
    deadline = time.monotonic() + timeout
    while runner.podman_user(
        ["exec", runner.settings.app_pod + "-db", "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/3306"],
        quiet=True,
    ).returncode:
        if time.monotonic() >= deadline:
            raise CtlError("MariaDB did not open its loopback listener")
        time.sleep(2)
    ready, _ = dbops.wait_db_accepting(
        runner, secrets.need_db_password(runner), max(0, deadline - time.monotonic())
    )
    if not ready:
        raise CtlError("MariaDB did not accept the root connection")


def database(runner: Runner) -> None:
    s = runner.settings
    stop(runner, s.waf_pod, s.waf_pod)
    stop(runner, s.app_pod, s.instance)
    spec = podspec.database_only(podspec.read(s))
    # Join neither the WAF network nor any host port.
    runner.podman_user(
        ["kube", "play", "--network", s.net_name, "-"], input_text=yaml.safe_dump(spec), check=True
    )
    wait_database(runner)


def snapshot(runner: Runner) -> str:
    """A boot-grace skip returns zero. Require fresh stamps AND a real snapshot."""
    s = runner.settings
    for mode in ("full", "verify"):
        # The drill restores from the separate docs tier. Capture it during
        # the same maintenance window, even before the first hourly timer.
        if mode == "verify" and backup.cmd_backup(runner, ["docs"]):
            raise CtlError("document backup failed. No migration was attempted")
        stamp = s.emr_home / "backup" / f".last-{mode}-ok"
        before = stamp.stat().st_mtime_ns if stamp.exists() else -1
        if (
            backup.cmd_backup(runner, [mode])
            or not stamp.exists()
            or stamp.stat().st_mtime_ns <= before
        ):
            raise CtlError(f"backup {mode} did not complete. No migration was attempted")
    ctx = backup.BackupContext(runner)
    try:
        result = ctx.run_restic(
            ["snapshots", "--latest", "1", "--host", ctx.snapshot_host, "--tag", "db", "--json"],
            capture=True,
        )
        rows = json.loads(result.stdout) if not result.returncode else []
        if len(rows) != 1 or not re.fullmatch("[a-f0-9]{64}", rows[0]["id"]):
            raise CtlError("unable to identify the recovery snapshot")
        return str(rows[0]["id"])
    finally:
        ctx.close()


def before_edge(runner: Runner) -> None:
    s = runner.settings
    testing = location(s, "testing")
    if not testing.exists():
        return
    state = load(testing)
    for suffix in ("carlos", "drugref"):
        ctr = f"{s.app_pod}-{suffix}"
        if not lifecycle2._wait_container_healthy(
            runner,
            ctr,
            time.time() + lifecycle2.ready_budgets(runner)[ctr],
            lifecycle2._FALLBACK_PROBES[suffix],
        ):
            raise CtlError(f"{ctr} failed readiness. WAF remains stopped")
    helper(runner, state, "probe")
    testing.unlink()


def verify_identity(s: Settings, state: Dict[str, Any]) -> None:
    if state["province"] != release.province(s) or state["database"] != dbops.require_db_identifier(
        s
    ):
        raise CtlError("release province/database mismatch. Refusing to change clinical identity")


def cutover(runner: Runner, verb: str, args: List[str]) -> int:
    s = runner.settings
    pending = location(s, "pending.json")
    current = location(s, "release.json")
    maintenance = location(s, "maintenance")
    testing = location(s, "testing")
    existing = guard.datadir_initialized(s.data_dir)
    if current.exists():
        verify_identity(s, load(current))
    if verb in ("db-baseline", "import-o19", "cds-import") and pending.exists():
        state = load(pending)
        verify_identity(s, state)
        if state["phase"] != "candidate" or state["action"] not in (
            ("upgrade", "db-baseline") if verb == "db-baseline" else (verb,)
        ):
            raise CtlError("another release action is pending")
        state.update(action=verb, args=args if verb == "db-baseline" else [])
    elif verb == "finish-install":
        state = load(pending)
        if state["action"] in ("import-o19", "cds-import") and state["phase"] == "candidate":
            raise CtlError("inspect the import ledger and explicitly resume the import")
        verify_identity(s, state)
        if state["release"] != release.manifest()["release"]:
            raise CtlError("resume with the release used to start the operation")
        verb, args = state["action"], state["args"]
    else:
        if pending.exists():
            raise CtlError("incomplete release. Inspect release-status and use finish-install")
        if verb == "install" and existing:
            raise CtlError("initialized datadir. Use upgrade to require a verified backup")
        if verb != "install" and not existing:
            raise CtlError("no existing MariaDB data. Check mounts before continuing")
        if verb not in ("install", "upgrade", "db-baseline") and not current.exists():
            raise CtlError("adopt this installation with upgrade first")
        state = {
            "release": release.manifest()["release"],
            "schema": release.manifest()["schema"],
            "province": release.province(s),
            "database": dbops.require_db_identifier(s),
            "demo": args == ["--demo"],
            "action": verb,
            "args": args if verb not in ("import-o19", "cds-import") else [],
            "existing": existing,
            "phase": "candidate",
        }
        if verb == "rollback":
            previous = load(location(s, "previous.json"))
            verify_identity(s, previous)
            active = load(current)
            if not previous.get("schema") or previous["schema"] != active.get("schema"):
                raise CtlError("rollback crosses schema levels. Restore the matching backup first")
            state.update(
                release=previous["release"], images=previous["images"], schema=previous["schema"]
            )
        elif verb in ("install", "upgrade") or not current.exists():
            state["images"] = release.build(runner)
        else:
            active = load(current)
            state.update(
                images=active["images"], release=active["release"], schema=active["schema"]
            )
    release.check_images(runner, state["images"])
    validate.validate_instance(runner)
    lifecycle2.validate_rendered(runner)
    lifecycle2.datadir_guard(runner)
    lifecycle2.db_isolation_gate(runner)
    secrets.preflight_reseal(runner)
    secrets.need_db_password(runner)
    if secrets.bundle_available(runner):
        secrets.cmd_secrets_render(runner)
    if state["existing"] and not existing:
        raise CtlError("restore the original data volume before resuming")
    lifecycle2.require_alert_channel(runner)
    lifecycle2.require_heartbeat(runner)
    lifecycle2.require_dr_posture(runner)
    save(maintenance, state)
    save(pending, state)
    database(runner)
    if verb not in ("db-baseline", "import-o19"):
        helper(runner, state, "preflight")
    if state["existing"] and "snapshot" not in state:
        state["snapshot"] = snapshot(runner)
        save(pending, state)
    if state["phase"] == "candidate":
        if verb == "db-baseline":
            helper(runner, state, verb, args)
        if verb in ("install", "upgrade", "db-baseline"):
            release.config_diff(s, apply=True)
            if not dbops.provision_db_accounts(runner):
                raise CtlError("database account provisioning failed")
        if verb in ("install", "upgrade", "db-baseline", "db-migrate"):
            helper(runner, state, "migrate")
        elif verb == "db-apply-settings":
            helper(runner, state, "settings")
        elif verb != "rollback":
            helper(runner, state, verb.removeprefix("db-"), args)
        helper(runner, state, "validate")
        state["phase"] = "validated"
        save(pending, state)
    if verb in ("install", "upgrade", "db-baseline", "rollback"):
        edge.install_policy(runner, state["images"])
    stop(runner, s.app_pod, s.instance)
    podspec.render(s, state["images"])
    save(testing, state)
    maintenance.unlink()
    try:
        if lifecycle2.cmd_play(runner, []):
            raise CtlError("release readiness failed")
    except BaseException:
        save(maintenance, state)
        stop(runner, s.waf_pod, s.waf_pod)
        raise
    if current.exists() and load(current)["images"] != state["images"]:
        save(location(s, "previous.json"), load(current))
    state["phase"] = "ready"
    state.pop("args", None)
    state["demo"] = False
    save(current, state)
    pending.unlink()
    log(
        f"Release validated for {state['province'].upper()}. "
        f"Check {s.data_dir}/release-state/bootstrap/initial-admin.txt on first install"
    )
    return 0


def command(runner: Runner, verb: str, args: List[str]) -> int:
    s = runner.settings
    if verb == "config" and args == ["diff"]:
        return release.config_diff(s)
    if verb == "config":
        raise CtlError("usage: carlos-ctl config diff")
    if verb in ("install", "upgrade") and args == ["--plan"]:
        print(
            f"{verb} {release.manifest()['release']} {release.province(s).upper()} "
            f"database {dbops.require_db_identifier(s)}"
        )
        print("Verify packages, build candidates, stop WAF and app, start database only")
        if verb == "upgrade":
            print("Require fresh full backup and successful restore drill")
        print("Provision, migrate, validate, check DrugRef and PDF, then start WAF")
        return release.config_diff(s)
    if verb == "db-baseline" and args not in ([], ["--dry-run"], ["--stamp-only"]):
        raise CtlError("usage: db-baseline [--dry-run|--stamp-only]")
    if (
        args
        and verb not in ("import-o19", "o19-preflight", "cds-import", "cds-export", "db-baseline")
        and not (verb == "install" and args == ["--demo"])
    ):
        raise CtlError(f"unexpected arguments to {verb}")
    if verb == "release-status":
        for name in ("release.json", "pending.json", "previous.json"):
            if location(s, name).exists():
                info = load(location(s, name))
                print(
                    name,
                    *(
                        info.get(k, "-")
                        for k in ("release", "province", "database", "phase", "snapshot")
                    ),
                )
        return 0
    pending = location(s, "pending.json")
    if verb == "db-repair" and pending.exists():
        candidate = load(pending)
        verify_identity(s, candidate)
        release.check_images(runner, candidate["images"])
        if (
            candidate["phase"] != "candidate"
            or candidate["action"] not in ("install", "upgrade", "db-migrate", "db-baseline")
            or (candidate["existing"] and not candidate.get("snapshot"))
        ):
            raise CtlError("repair needs fenced migration and a verified backup of existing data")
        runner.require_db_running()
        helper(runner, candidate, "repair")
        return 0
    if verb == "db-baseline" and args == ["--dry-run"]:
        runner.require_db_running()
        helper(runner, {"images": release.build(runner)}, verb, args)
        return 0
    if verb in (
        "db-info",
        "db-validate",
        "clinical-check",
        "release-render",
        "cds-export",
        "o19-preflight",
    ):
        if pending.exists() and verb in ("release-render", "o19-preflight", "cds-export"):
            raise CtlError("finish the pending operation first")
        record = pending if pending.exists() else location(s, "release.json")
        state = load(record)
        verify_identity(s, state)
        if verb == "release-render":
            podspec.render(s, state["images"])
            return 0
        release.check_images(runner, state["images"])
        runner.require_db_running()
        helper(
            runner, state, "probe" if verb == "clinical-check" else verb.removeprefix("db-"), args
        )
        return 0
    return cutover(runner, verb, args)
