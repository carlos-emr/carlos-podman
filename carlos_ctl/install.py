# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Recoverable release cutover. Only the ordinary play path can open the front door."""

import fcntl
import json
import os
import pwd
import re
import stat
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import yaml

from . import backup, dbops, edge, guard, lifecycle2, podspec, release, secrets, validate
from .config import Settings
from .runner import Runner
from .util import (
    CtlError,
    atomic_write,
    chown_to_service_user,
    first_match,
    log,
    properties_unescape_value,
)

WRITES = {
    "install",
    "finish-install",
    "upgrade",
    "db-repair",
    "db-sync-reporting",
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
    scheduled = verb == "backup" and args[:1] not in (["status"], ["restore"])
    maintenance = (
        verb in WRITES
        or verb in ("rollback", "rebuild", "db-migrate")
        or (verb == "backup" and args[:1] == ["restore"])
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
        if scheduled and location(s, "pending.json").exists():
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
    atomic_write(path, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o644, durable=True)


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
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=0o700)
        if not chown_to_service_user(path, s.service_user):
            # Only undo our own empty mkdir. Do not trust a root-owned
            # mount on the next attempt.
            path.rmdir()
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
    runner: Runner,
    state: Dict[str, Any],
    verb: str,
    args: Optional[List[str]] = None,
    *,
    report_password: str = "",
) -> None:
    s = runner.settings
    request: Dict[str, Any] = {"verb": verb, "args": args or []}
    if verb == "reporting":
        request["report_password"] = report_password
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
    if pod == runner.settings.app_pod:
        lifecycle2.cleanup_stopped_app(runner)


def wait_database(runner: Runner, timeout: float = 300) -> None:
    # MariaDB's entrypoint starts a socket-only temporary server, then sets
    # the root hash just before stopping it. Even a successful socket query
    # at that point can race shutdown. Wait for the final loopback listener.
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CtlError("MariaDB did not open its loopback listener")
        probe = runner.podman_user(
            [
                "exec",
                runner.settings.app_pod + "-db",
                "bash",
                "-c",
                "exec 3<>/dev/tcp/127.0.0.1/3306",
            ],
            quiet=True,
            timeout=min(10, remaining),
        )
        if not probe.returncode:
            break
        time.sleep(max(0, min(2, deadline - time.monotonic())))
    password = secrets.need_db_password(runner)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CtlError("MariaDB connection deadline expired")
    ready, _ = dbops.wait_db_accepting(runner, password, remaining)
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
    receipt = backup.MaintenanceBackup()
    for mode in ("full", "verify"):
        # The drill restores from the separate docs tier. Capture it during
        # the same maintenance window, even before the first hourly timer.
        if mode == "verify" and backup.cmd_backup(runner, ["docs"]):
            raise CtlError("document backup failed. No migration was attempted")
        stamp = s.emr_home / "backup" / f".last-{mode}-ok"
        before = stamp.stat().st_mtime_ns if stamp.exists() else -1
        if (
            backup.cmd_backup(runner, [mode], require_source=mode == "verify", maintenance=receipt)
            or not stamp.exists()
            or stamp.stat().st_mtime_ns <= before
        ):
            raise CtlError(f"backup {mode} did not complete. No migration was attempted")
        if not re.fullmatch("[a-f0-9]{64}", receipt.snapshot_id):
            raise CtlError("unable to identify the recovery snapshot")
    return receipt.snapshot_id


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


@contextmanager
def edge_start(runner: Runner) -> Iterator[None]:
    """Only the explicit, clinically tested WAF start may precede commit."""
    s = runner.settings
    if not location(s, "pending.json").exists():
        before_edge(runner)
        yield
        return
    if not location(s, "testing").exists():
        raise CtlError("release has not reached the clinical checks")
    before_edge(runner)
    # Authorization is one byte buffered by the kernel, never file contents.
    # ExecCondition consumes it once. Even SIGKILL closes the controller's
    # descriptor, so a leftover FIFO cannot authorize a subsequent start.
    permit = s.run_secrets_dir / "start-waf"
    permit.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    permit.unlink(missing_ok=True)
    os.mkfifo(permit, 0o600)
    fd = os.open(permit, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid():
            raise CtlError("invalid WAF start pipe")
        os.fchmod(fd, 0o644)
        os.write(fd, b"1")
        yield
        try:
            if os.read(fd, 1):
                raise CtlError("WAF start condition did not run. Reapply the Podman role")
        except BlockingIOError:
            pass  # the user unit consumed the only byte
    finally:
        os.close(fd)
        permit.unlink(missing_ok=True)


def verify_identity(s: Settings, state: Dict[str, Any]) -> None:
    if state["province"] != release.province(s) or state["database"] != dbops.require_db_identifier(
        s
    ):
        raise CtlError("release province/database mismatch. Refusing to change clinical identity")


_TARGET_FIELDS = ("images", "release", "schema", "province", "database")


def predecessor(s: Settings, current: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the recovery point and its image set together across maintenance."""
    if "predecessor" in current:
        return dict(current["predecessor"])
    # Older controllers stored the last operation's snapshot. Only a release
    # switch could have taken that dump against the previous images.
    previous = location(s, "previous.json")
    if (
        current.get("action") in ("upgrade", "rollback", "db-baseline")
        and current.get("snapshot")
        and previous.is_file()
    ):
        target = load(previous)
        return {**{key: target[key] for key in _TARGET_FIELDS}, "snapshot": current["snapshot"]}
    return {}


def begin_restore(runner: Runner, snapshot_id: str) -> bool:
    """Invalidate acceptance before the first live write, including a failed load."""
    s = runner.settings
    current = location(s, "release.json")
    pending = location(s, "pending.json")
    if not current.is_file() and not pending.is_file():
        return False
    if current.is_file():
        target = load(current)
        prior = predecessor(s, target)
        if prior.get("snapshot") == snapshot_id:
            target = prior
    else:
        target = load(pending)
    verify_identity(s, target)
    record = {key: target[key] for key in _TARGET_FIELDS}
    record.update(
        controller=release.manifest()["release"],
        action="restore",
        args=[],
        existing=True,
        phase="restoring",
        demo=False,
    )
    stop(runner, s.waf_pod, s.waf_pod)
    save(pending, record)
    save(location(s, "maintenance"), record)
    location(s, "testing").unlink(missing_ok=True)
    return True


def restore_accounts(runner: Runner, state: Dict[str, Any]) -> None:
    """Restore grants against the recovered configuration while only MariaDB runs."""
    lines = effective(runner.settings).splitlines()
    password = properties_unescape_value(first_match(lines, "db_reporting_password") or "")
    if first_match(lines, "db_reporting_username") != "carlos_report" or password in (
        "__SEALED__", "__UNPROVISIONED__"
    ):
        raise CtlError("restore the reporting credentials before finish-install")
    secrets.validate_db_password(password, "reporting")
    dbops.restore_db_accounts(runner)
    helper(runner, state, "reporting", report_password=password)
    # sync-reporting finishes with the same Flyway, schema and grant checks as validate.
    helper(runner, state, "sync-reporting")


def complete_restore(s: Settings, *, rewound: bool = False) -> None:
    pending = location(s, "pending.json")
    record = load(pending)
    if record["action"] != "restore" or record["phase"] != "restoring":
        raise CtlError("restore checkpoint changed. Keep the release offline")
    record.update(phase="restored", rewound=rewound)
    save(pending, record)


def cutover(runner: Runner, verb: str, args: List[str]) -> int:
    s = runner.settings
    pending = location(s, "pending.json")
    current = location(s, "release.json")
    maintenance = location(s, "maintenance")
    testing = location(s, "testing")
    existing = guard.datadir_initialized(s.data_dir)
    if current.exists():
        verify_identity(s, load(current))
    if verb in ("upgrade", "db-baseline", "import-o19", "cds-import") and pending.exists():
        state = load(pending)
        verify_identity(s, state)
        # A first adoption may have restored an unmanaged, pre-Flyway database.
        # Only an explicit adoption command may migrate it, with a new backup.
        readopt = (
            not current.exists()
            and verb in ("upgrade", "db-baseline")
            and state["action"] == "restore"
            and state["phase"] == "restored"
        )
        retry_import = (
            verb in ("import-o19", "cds-import")
            and state["phase"] == "candidate"
            and state["action"] == verb
        )
        retry_baseline = (
            verb == "db-baseline"
            and state["phase"] in ("candidate", "stamping")
            and state["action"] in ("upgrade", "db-baseline")
        )
        if not (readopt or retry_import or retry_baseline):
            raise CtlError("another release action is pending")
        if state.get("controller", state["release"]) != release.manifest()["release"]:
            raise CtlError("resume with the release used to start the operation")
        state.pop("rewound", None)
        state.update(action=verb, args=args if verb == "db-baseline" else [], phase="candidate")
    elif verb == "finish-install":
        # Also recover the first marker left by older controllers.
        state = load(pending if pending.exists() or not maintenance.exists() else maintenance)
        if state["phase"] == "restoring":
            raise CtlError("restore incomplete. Re-run backup restore before finish-install")
        if state["phase"] == "stamping":
            raise CtlError(
                "baseline stamp interrupted. Inspect db-info before retrying db-baseline"
            )
        if state["action"] in ("import-o19", "cds-import") and state["phase"] == "candidate":
            raise CtlError("inspect the import ledger and explicitly resume the import")
        verify_identity(s, state)
        if state.get("controller", state["release"]) != release.manifest()["release"]:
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
            "controller": release.manifest()["release"],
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
    if state["phase"] not in ("candidate", "stamped", "restored", "validated"):
        raise CtlError("unrecognized release phase. Inspect release-status")
    if verb == "rollback":
        active = load(current)
        # A crash during the final metadata swap may have already committed
        # the target. Its predecessor is still recorded in the pending file.
        previous = (
            active
            if "replaced" in state and active["images"] == state["images"]
            else load(location(s, "previous.json"))
        )
        verify_identity(s, previous)
        if (
            state["images"] != previous["images"]
            or state["release"] != previous["release"]
            or not state.get("schema")
            or state["schema"] != previous.get("schema")
            or state["schema"] != active.get("schema")
        ):
            raise CtlError("rollback target or schema changed. Restore the matching backup")
    if verb in ("install", "upgrade", "db-baseline") and state["phase"] != "validated":
        release.config_diff(s)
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
    # The durable resume record must exist before any fence is raised.
    save(pending, state)
    save(maintenance, state)
    database(runner)
    if verb not in ("db-baseline", "import-o19"):
        helper(runner, state, "preflight")
    if state["existing"] and "snapshot" not in state and verb != "restore":
        state["snapshot"] = snapshot(runner)
        save(pending, state)
    if state["phase"] in ("candidate", "stamped"):
        if verb == "db-baseline" and state["phase"] != "stamped":
            if args == ["--stamp-only"]:
                state["phase"] = "stamping"
                save(pending, state)
            helper(runner, state, verb, args)
            if args == ["--stamp-only"]:
                state.update(phase="stamped", args=[])
                save(pending, state)
                log("Baseline stamped. Review db-info and run finish-install to migrate")
                return 0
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
    # Startup retries must prove the live database still matches. Never
    # re-run an import merely because its clinical probes were interrupted.
    if verb == "restore":
        restore_accounts(runner, state)
    else:
        helper(runner, state, "validate")
    if verb == "restore" and state.pop("rewound", False):
        # No timer or external backup can run while pending. Re-anchor the
        # binlogs past the discarded timeline before letting writers resume.
        state["recovery_snapshot"] = snapshot(runner)
    state["phase"] = "validated"
    save(pending, state)
    if verb in ("install", "upgrade", "db-baseline", "rollback", "restore"):
        edge.install_policy(runner, state["images"])
    stop(runner, s.app_pod, s.instance)
    podspec.render(s, state["images"])
    save(testing, state)
    maintenance.unlink()
    try:
        if lifecycle2.cmd_play(runner, []):
            raise CtlError("release readiness failed")
        if current.exists() and load(current)["images"] != state["images"]:
            state["replaced"] = load(current)
            save(pending, state)
        replaced = state.pop("replaced", None)
        if replaced:
            # Save only one generation. A restore that switched images has
            # no pre-change dump and must not inherit a stale association.
            state["predecessor"] = (
                {**{key: replaced[key] for key in _TARGET_FIELDS}, "snapshot": state["snapshot"]}
                if state.get("snapshot")
                else {}
            )
        elif current.exists():
            state["predecessor"] = predecessor(s, load(current))
        state.update(phase="ready", demo=False)
        state.pop("args", None)
        save(current, state)
        if replaced:
            save(location(s, "previous.json"), replaced)
        pending.unlink()
    except BaseException:
        try:
            save(maintenance, load(pending))
        finally:
            stop(runner, s.waf_pod, s.waf_pod)
        raise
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
    if verb == "finish-install" and args == ["--database-only"]:
        # Recovery after a reboot in the middle of a load or baseline.
        # A normal play is unsafe until the operator has reconciled the DB.
        recovery = load(location(s, "pending.json"))
        if not location(s, "maintenance").is_file() or not guard.datadir_initialized(s.data_dir):
            raise CtlError("database-only recovery requires fenced, initialized data")
        verify_identity(s, recovery)
        validate.validate_instance(runner)
        lifecycle2.validate_rendered(runner)
        lifecycle2.datadir_guard(runner)
        lifecycle2.db_isolation_gate(runner)
        secrets.need_db_password(runner)
        database(runner)
        log("Recovery database ready. Application and WAF remain stopped")
        return 0
    if verb == "db-baseline" and args not in ([], ["--dry-run"], ["--stamp-only"]):
        raise CtlError("usage: db-baseline [--dry-run|--stamp-only]")
    if (
        args
        and verb not in ("import-o19", "o19-preflight", "cds-import", "cds-export", "db-baseline")
        and not (verb == "install" and args == ["--demo"])
    ):
        raise CtlError(f"unexpected arguments to {verb}")
    if verb == "db-sync-reporting":
        return dbops.retry_reporting(runner)
    if verb == "release-status":
        for name in ("release.json", "pending.json", "previous.json"):
            if location(s, name).exists():
                info = load(location(s, name))
                if name == "release.json":
                    info["predecessor_snapshot"] = predecessor(s, info).get("snapshot", "-")
                print(
                    name,
                    *(
                        info.get(k, "-")
                        for k in (
                            "release",
                            "province",
                            "database",
                            "phase",
                            "snapshot",
                            "recovery_snapshot",
                            "predecessor_snapshot",
                        )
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
