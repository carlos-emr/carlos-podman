# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Contract between the Debian payload, maintenance pod, and existing host tooling."""

import hashlib
import json
import os
from pathlib import Path

import pytest
import yaml

from carlos_ctl import cli, install, lifecycle2, podspec, release
from carlos_ctl.util import CtlError


@pytest.mark.parametrize("province,expected", [("ON", "on"), ("bc", "bc"), ("generic", "on")])
def test_install_diff_redacts_and_preserves_site(mk_settings, province, expected, capsys):
    s = mk_settings(f"CARLOS_PROVINCE={province}\n")
    for file in (s.properties_file, s.drugref_properties_file):
        file.parent.mkdir(parents=True)
        file.write_text("db_password=private-marker\n")
    before = "RX_ALLERGY_CHECKING=no\nclinic.label=custom\n"
    s.properties_file.write_text(before + s.properties_file.read_text())
    release.config_diff(s)
    assert "private-marker" not in capsys.readouterr().out
    assert "carlos.flyway" not in s.properties_file.read_text()
    release.config_diff(s, True)
    rendered = s.properties_file.read_text()
    assert before in rendered
    assert f"billregion={expected.upper()}" in rendered
    assert f"classpath:db/migration/common,classpath:db/migration/{expected}" in rendered
    assert "carlos.flyway.onBoot=validate" in rendered
    assert "jdbc:mariadb://127.0.0.1:3306/drugref2" in s.drugref_properties_file.read_text()
    release.config_diff(s, True)
    assert rendered == s.properties_file.read_text()
    assert "private-marker" not in capsys.readouterr().out


def test_legacy_stock_removal_never_discards_custom_values(tmp_path, monkeypatch):
    stock = [f"legacy_{i}=true" for i in range(60)]
    (tmp_path / "legacy.sha256").write_text(
        "\n".join(hashlib.sha256(v.encode()).hexdigest() for v in stock)
    )
    monkeypatch.setattr(release, "ROOT", tmp_path)
    site = ["legacy_1=false", "legacy_40=custom", "IS_PIN_ENCRYPTED=yes"]
    old = "\n".join(stock + site)
    after, inherited = release.overlay(old)
    assert "legacy_1" not in inherited and "legacy_40" not in inherited
    assert "legacy_2" in inherited
    assert all(value in after for value in site)
    assert release.overlay(after) == (after, [])
    with pytest.raises(CtlError):
        release.overlay(old + "\nkey=continued\\")


def test_release_identity(mk_settings):
    with pytest.raises(CtlError):
        release.province(mk_settings("CARLOS_PROVINCE=QC\n"))
    with pytest.raises(CtlError):
        install.verify_identity(
            mk_settings("CARLOS_PROVINCE=ON\n"), {"province": "bc", "database": "carlos"}
        )


def test_no_floating_release_packages(tmp_path):
    meta = release.manifest()
    assert set(meta["packages"]) == {
        "carlos-emr_2026.08.0.beta10_amd64.deb",
        "carlos-ctl_1.3.7_all.deb",
        "carlos-emr-drugref_2026.08.0.beta10_all.deb",
    }
    path = tmp_path / "artifact"
    path.write_bytes(b"tampered")
    for digest in meta["packages"].values():
        with pytest.raises(CtlError, match="verification failed"):
            release.verify(path, digest)


@pytest.mark.parametrize("verb", sorted(install.WRITES | {"db-migrate"}))
def test_locking(verb):
    assert cli._gating(verb, []) == (True, True)


def test_maintenance_excludes_scheduled_backup(mk_settings):
    s = mk_settings()
    with install.release_lock(s, "backup", ["docs"]):
        with install.release_lock(s, "backup", ["binlogs"]):
            with pytest.raises(CtlError), install.release_lock(s, "upgrade", []):
                pytest.fail("overlapping maintenance")
        with pytest.raises(CtlError), install.release_lock(s, "backup", ["restore"]):
            pytest.fail("restore overlapped a backup")
    with install.release_lock(s, "install", []):
        with pytest.raises(CtlError), install.release_lock(s, "backup", ["full"]):
            pytest.fail("backup ran during maintenance")


def test_skip_is_not_a_backup(monkeypatch, mk_runner):
    runner = mk_runner()
    monkeypatch.setattr(install.backup, "cmd_backup", lambda *a, **k: 0)
    with pytest.raises(CtlError, match="backup full"):
        install.snapshot(runner)


def test_sealed_credentials_and_operator_keys(mk_runner):
    runner = mk_runner("CARLOS_PROVINCE=on\nCARLOS_DB_ROOT_PASSWORD=test-root\n")
    s = runner.settings
    s.properties_file.parent.mkdir(parents=True)
    s.properties_file.write_text("db_password=__SEALED__\ndb_reporting_password=__SEALED__\n")
    with pytest.raises(CtlError, match="sealed"):
        install.effective(s)
    s.run_secrets_dir.mkdir(exist_ok=True)
    (s.run_secrets_dir / "carlos-db.properties").write_text(
        "db_password=private-db\ndb_reporting_password=private-report\n"
    )
    assert "__SEALED__" not in install.effective(s)
    assert "private-report" in install.effective(s)
    (s.data_dir / "release-state").mkdir(parents=True, mode=0o700)
    install.helper(runner, {"images": {"provisioner": "localhost/helper:v1"}}, "validate")
    assert "test-root" not in str(runner.calls)
    assert "private-report" not in str(runner.calls)
    assert "private-db" not in str(runner.calls)


def test_database_only_and_full_spec_are_separate(tmp_path):
    def node(name, volume):
        return {
            "name": name,
            "command": ["true"],
            "volumeMounts": [{"name": volume}],
            "env": [{"name": "CATALINA_OPTS", "value": "-Xmx1g"}],
        }

    pod = {
        "spec": {
            "containers": [
                node("db", "db"),
                node("carlos", "docs"),
                node("drugref", "drugref"),
                node("vmagent", "metrics"),
                node("mysqld-exporter", "metrics"),
            ],
            "initContainers": [
                node("db-init", "db"),
                node("carlos-init", "docs"),
                node("drugref-init", "drugref"),
                node("tls-init", "tls"),
            ],
            "volumes": [{"name": v} for v in ("db", "docs", "drugref", "metrics", "tls")],
        }
    }
    maintenance = podspec.database_only(pod)["spec"]
    assert [c["name"] for c in maintenance["containers"]] == ["db"]
    assert [v["name"] for v in maintenance["volumes"]] == ["db"]
    managed = podspec.managed(
        pod, dict.fromkeys(release.TARGETS, "local"), tmp_path, tmp_path / "run"
    )
    full = {c["name"]: c for c in managed["spec"]["containers"]}
    assert set(full) == {"carlos", "drugref", "renderer", "db", "vmagent", "mysqld-exporter"}
    assert set(v["name"] for v in full["renderer"]["volumeMounts"]) == {
        "renderer-prefix",
        "renderer-scratch",
    }
    assert full["renderer"]["securityContext"]["runAsNonRoot"]
    assert "ports" not in full["renderer"]
    scratch = next(v for v in managed["spec"]["volumes"] if v["name"] == "renderer-scratch")
    assert scratch["hostPath"]["path"] == str(tmp_path / "run/runtime/renderer-scratch")
    assert "--no-sandbox" not in yaml.safe_dump(managed)
    init = {c["name"]: c for c in managed["spec"]["initContainers"]}
    assert "db_username=carlos" in init["carlos-init"]["command"][-1]
    assert "db_user=drugref" in init["drugref-init"]["command"][-1]
    assert len(pod["spec"]["containers"]) == 5
    pod["spec"]["containers"][0]["ports"] = [{"hostPort": 3306}]
    with pytest.raises(CtlError):
        podspec.database_only(pod)


def test_maintenance_and_testing_gates(mk_runner, monkeypatch):
    runner = mk_runner()
    s = runner.settings
    install.save(install.location(s, "maintenance"), {})
    with pytest.raises(CtlError, match="maintenance"):
        lifecycle2.cmd_play(runner, [])
    testing = install.location(s, "testing")
    install.save(testing, {})
    monkeypatch.setattr(lifecycle2, "_wait_container_healthy", lambda *_: False)
    with pytest.raises(CtlError, match="WAF remains stopped"):
        install.before_edge(runner)
    assert testing.is_file()


def test_dry_run_never_starts_containers(mk_runner):
    runner = mk_runner("CARLOS_PROVINCE=bc\n")
    s = runner.settings
    s.properties_file.parent.mkdir(parents=True)
    s.properties_file.write_text("IS_PIN_ENCRYPTED=yes\n")
    for verb in ("install", "upgrade"):
        assert install.command(runner, verb, ["--plan"]) == 0
    assert not runner.calls
    assert not install.location(s, "pending.json").exists()


def test_reference_has_both_provinces():
    records = json.loads((Path(__file__).parents[1] / "parity/reference.json").read_text())
    assert records["release"] == release.manifest()["release"]
    assert records["on"]["history"] == 101
    assert records["bc"]["history"] == 99
    assert records["on"]["sha256"] != records["bc"]["sha256"]


def test_previous_role_paths_and_site_paths(mk_settings):
    s = mk_settings("CARLOS_PROVINCE=bc\n")
    for file in (s.properties_file, s.drugref_properties_file):
        file.parent.mkdir(parents=True)
        file.write_text("")
    s.properties_file.write_text(
        "tomcat_path=/var/lib/tomcat/\nBASE_DOCUMENT_DIR=/var/lib/CarlosDocument\n"
    )
    release.config_diff(s, True)
    assert "tomcat_path=/usr/local/tomcat/\n" in s.properties_file.read_text()
    assert "BASE_DOCUMENT_DIR=/var/lib/CarlosDocument/\n" in s.properties_file.read_text()
    custom = "tomcat_path=/site/tomcat/\nBASE_DOCUMENT_DIR=/site/docs/\n"
    s.properties_file.write_text(custom)
    release.config_diff(s, True)
    assert s.properties_file.read_text().startswith(custom)


def test_pull_preserves_role_and_managed_image_discovery(mk_runner, tmp_path):
    runner = mk_runner()
    spec = tmp_path / "pod.yaml"
    spec.write_text(
        'containers:\n- image: "registry.example/waf:v1"\n'
        "- image: registry.example/db:v2\n"
        "- image: localhost/clinic-carlos:v3\n"
    )
    lifecycle2._pull_images(runner, [spec])
    assert runner.called_with("pull", "registry.example/waf:v1")
    assert runner.called_with("pull", "registry.example/db:v2")
    assert not runner.called_with("pull", "localhost/clinic-carlos:v3")


@pytest.fixture(params=["on", "bc"])
def cutover(request, mk_runner, monkeypatch):
    runner = mk_runner(f"CARLOS_PROVINCE={request.param}\n")
    s = runner.settings
    events = []
    pending = install.location(s, "pending.json")
    maintenance = install.location(s, "maintenance")
    monkeypatch.setattr(install.guard, "datadir_initialized", lambda *_: True)
    monkeypatch.setattr(release, "build", lambda *_: {"carlos": "candidate"})
    monkeypatch.setattr(release, "check_images", lambda *_: None)
    monkeypatch.setattr(install.validate, "validate_instance", lambda *_: None)
    for name in (
        "validate_rendered",
        "datadir_guard",
        "db_isolation_gate",
        "require_alert_channel",
        "require_heartbeat",
        "require_dr_posture",
    ):
        monkeypatch.setattr(lifecycle2, name, lambda *_: None)
    monkeypatch.setattr(install.secrets, "preflight_reseal", lambda *_: None)
    monkeypatch.setattr(install.secrets, "need_db_password", lambda *_: "test-only")
    monkeypatch.setattr(install.secrets, "bundle_available", lambda *_: False)
    monkeypatch.setattr(install, "database", lambda *_: events.append("database"))
    monkeypatch.setattr(install, "stop", lambda *a: events.append("stop " + a[1]))
    monkeypatch.setattr(install.dbops, "provision_db_accounts", lambda *_: True)
    monkeypatch.setattr(
        install, "restore_accounts", lambda *_: events.extend(["accounts", "validate"])
    )
    monkeypatch.setattr(
        release,
        "config_diff",
        lambda *a, **k: events.append("config" if k.get("apply") else "plan"),
    )
    monkeypatch.setattr(install.edge, "install_policy", lambda *_: None)
    monkeypatch.setattr(podspec, "render", lambda *_: None)
    monkeypatch.setattr(lifecycle2, "_wait_container_healthy", lambda *_: True)

    monkeypatch.setattr(install, "helper", lambda _runner, state, verb, *args: events.append(verb))
    monkeypatch.setattr(install, "snapshot", lambda *_: "a" * 64)
    monkeypatch.setattr(lifecycle2, "cmd_play", lambda *_: events.append("open") or 0)
    return runner, events, maintenance, pending


def test_failed_backup_and_failed_probe_are_resumable(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings

    def helper(runner, state, verb):
        events.append(verb)
        if verb == "probe" and events.count("probe") == 1:
            raise CtlError("print failed")

    def play(runner, args):
        assert not maintenance.exists()
        install.before_edge(runner)
        events.append("open")
        return 0

    def snapshot(runner):
        assert maintenance.exists()
        assert pending.stat().st_mode & 0o444 == 0o444
        events.append("backup")
        if events.count("backup") == 1:
            raise CtlError("restore failed")
        return "a" * 64

    monkeypatch.setattr(install, "helper", helper)
    monkeypatch.setattr(install, "snapshot", snapshot)
    monkeypatch.setattr(lifecycle2, "cmd_play", play)
    with pytest.raises(CtlError, match="restore failed"):
        install.command(runner, "upgrade", [])
    assert events == ["plan", "database", "preflight", "backup"]
    assert maintenance.exists() and pending.exists()
    with pytest.raises(CtlError, match="print failed"):
        install.command(runner, "finish-install", [])
    assert maintenance.exists() and install.load(pending)["phase"] == "validated"
    assert "open" not in events and events[-1] == "stop " + s.waf_pod
    assert install.command(runner, "finish-install", []) == 0
    assert events[-1] == "open" and events.count("migrate") == 1
    assert events.count("backup") == 2 and events.count("probe") == 2
    assert events.count("validate") == 2 and events.count("config") == 1
    assert not pending.exists() and not maintenance.exists()
    assert install.load(install.location(s, "release.json"))["snapshot"] == "a" * 64


def test_socket_only_bootstrap_server_never_gets_credentials(mk_runner):
    runner = mk_runner("CARLOS_DB_ROOT_PASSWORD=test-only\n")
    runner.script("bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/3306", rc=1)
    with pytest.raises(CtlError, match="loopback listener"):
        install.wait_database(runner, timeout=0)
    assert not runner.called_with("MYSQL_PWD")
    runner.results.clear()
    install.wait_database(runner)
    assert runner.called_with("MYSQL_PWD")
    assert "test-only" not in str(runner.calls)


def test_legacy_comments_and_java_properties(mk_settings, tmp_path, monkeypatch):
    s = mk_settings("CARLOS_PROVINCE=BC\n")
    stock = [f"legacy_{i}=yes" for i in range(50)]
    (tmp_path / "legacy.sha256").write_text(
        "\n".join(hashlib.sha256(v.encode()).hexdigest() for v in stock)
    )
    monkeypatch.setattr(release, "ROOT", tmp_path)
    for path in (s.properties_file, s.drugref_properties_file):
        path.parent.mkdir(parents=True, exist_ok=True)
    prefix = "  # End of example \\\n! Also a comment \\\nsite.path=dir\\\\\n"
    s.properties_file.write_text(
        prefix + "\n".join(stock) + "\n billregion : bc\n"
        "  carlos.flyway.onBoot migrate\n db_reporting_password : __SEALED__\n"
    )
    s.drugref_properties_file.write_text(" db_url : old\n db_driver legacy\n")
    release.config_diff(s, True)
    after = s.properties_file.read_text()
    assert after.startswith(prefix)
    assert "legacy_1" not in after
    assert "billregion=BC\n" in after and "carlos.flyway.onBoot=validate\n" in after
    assert "db_reporting_password=__SEALED__\n" in after
    assert "INTEGRATOR_LOGGING_ENABLED=false\n" in after
    assert "old" not in s.drugref_properties_file.read_text()
    assert "legacy" not in s.drugref_properties_file.read_text()
    s.drugref_properties_file.write_text("db_user=drugref\n db_user : root\n")
    with pytest.raises(CtlError, match="duplicate managed"):
        release.config_diff(s, True)
    assert s.properties_file.read_text() == after
    with pytest.raises(CtlError, match="escaped"):
        release.values(r"bill\u0072egion=ON")


def test_inventory_cannot_switch_existing_province(mk_runner, monkeypatch):
    runner = mk_runner("CARLOS_PROVINCE=on\n")
    s = runner.settings
    s.properties_file.parent.mkdir(parents=True)
    s.properties_file.write_text("billregion : BC\n")
    monkeypatch.setattr(install.guard, "datadir_initialized", lambda *_: True)
    with pytest.raises(CtlError, match="province conflicts"):
        install.command(runner, "upgrade", [])
    assert not runner.calls and not install.location(s, "pending.json").exists()


def test_mutations_fenced_during_cutover(mk_runner):
    runner = mk_runner()
    install.save(install.location(runner.settings, "pending.json"), {})
    for verb, args in (
        ("db-migrate", ["patch.sql"]),
        ("cert", ["selfsigned"]),
        ("cert", ["install"]),
        ("waf", ["reload"]),
    ):
        with pytest.raises(CtlError, match="release"):
            cli._dispatch(verb, args, runner)
    for verb, args in (("cert", []), ("waf", []), ("cert", ["status"]), ("waf", ["tail"])):
        assert cli._gating(verb, args) == (False, False)
    assert not runner.calls


def test_first_checkpoint_survives_interruption(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    save = install.save

    def interrupt(path, record):
        if path == maintenance:
            raise OSError("interrupted")
        save(path, record)

    monkeypatch.setattr(install, "save", interrupt)
    with pytest.raises(OSError, match="interrupted"):
        install.command(runner, "upgrade", [])
    assert install.load(pending)["phase"] == "candidate"
    assert events == ["plan"]
    monkeypatch.setattr(install, "save", save)
    assert install.command(runner, "finish-install", []) == 0
    assert events[-1] == "open" and not pending.exists()


def test_stamp_only_pauses_and_does_not_repeat(cutover):
    runner, events, maintenance, pending = cutover
    assert install.command(runner, "db-baseline", ["--stamp-only"]) == 0
    assert events == ["plan", "database", "db-baseline"]
    assert maintenance.exists() and install.load(pending)["phase"] == "stamped"
    assert install.command(runner, "finish-install", []) == 0
    assert events.count("db-baseline") == 1
    assert events.count("migrate") == 1 and events[-1] == "open"


def test_interrupted_stamp_requires_explicit_retry(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover

    def interrupt(*args):
        raise CtlError("stamp failed")

    monkeypatch.setattr(install, "helper", interrupt)
    with pytest.raises(CtlError, match="stamp failed"):
        install.command(runner, "db-baseline", ["--stamp-only"])
    assert maintenance.exists() and install.load(pending)["phase"] == "stamping"
    with pytest.raises(CtlError, match="stamp interrupted"):
        install.command(runner, "finish-install", [])
    assert "open" not in events


def _record(s, name):
    return dict(
        release=name,
        images={"carlos": name},
        schema="1.2.3",
        province=release.province(s),
        database="carlos",
        phase="ready",
    )


def test_retry_rollback_uses_previous_images(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    current, previous = (install.location(s, f) for f in ("release.json", "previous.json"))
    install.save(current, _record(s, "active"))
    install.save(previous, _record(s, "older"))
    monkeypatch.setattr(lifecycle2, "cmd_play", lambda *_: 1)
    with pytest.raises(CtlError, match="readiness failed"):
        install.command(runner, "rollback", [])
    assert maintenance.exists() and install.load(pending)["release"] == "older"
    monkeypatch.setattr(lifecycle2, "cmd_play", lambda *_: 0)
    install.save(previous, _record(s, "different"))
    with pytest.raises(CtlError, match="target or schema"):
        install.command(runner, "finish-install", [])
    install.save(previous, _record(s, "older"))
    assert install.command(runner, "finish-install", []) == 0
    assert install.load(current)["images"] == {"carlos": "older"}
    assert install.load(previous)["images"] == {"carlos": "active"}
    assert events.count("validate") == 2 and "migrate" not in events


def test_restore_uses_recorded_pre_upgrade_target(cutover):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    current = install.location(s, "release.json")
    installed = _record(s, "newer")
    installed.update(action="upgrade", snapshot="a" * 64)
    install.save(current, installed)
    install.save(install.location(s, "previous.json"), _record(s, "older"))
    assert install.begin_restore(runner, "a" * 64)
    assert maintenance.exists() and install.load(pending)["phase"] == "restoring"
    with pytest.raises(CtlError, match="restore incomplete"):
        install.command(runner, "finish-install", [])
    install.complete_restore(s)
    assert install.command(runner, "finish-install", []) == 0
    assert install.load(current)["images"] == {"carlos": "older"}
    assert events.index("accounts") < events.index("validate") < events.index("open")
    assert "migrate" not in events
    assert events[-1] == "open" and not maintenance.exists()


def test_waf_start_permission_lasts_for_one_restart(cutover):
    runner, events, _, pending = cutover
    s = runner.settings
    testing = install.location(s, "testing")
    install.save(pending, {})
    permit = s.run_secrets_dir / "start-waf"
    with pytest.raises(CtlError, match="clinical checks"), install.edge_start(runner):
        pytest.fail("WAF should stay closed")
    install.save(testing, {})
    with pytest.raises(OSError, match="restart failed"), install.edge_start(runner):
        assert permit.is_fifo() and not testing.exists() and events == ["probe"]
        raise OSError("restart failed")
    assert not permit.exists() and pending.exists()


@pytest.mark.parametrize("failure", ["reporting", "sync-reporting"])
def test_report_failure_keeps_resealed_credentials_and_incomplete_marker(
    mk_runner, monkeypatch, failure
):
    runner = mk_runner("CARLOS_PROVINCE=on\n")
    s = runner.settings
    for path in (s.properties_file, s.drugref_properties_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("db_password=old\ndb_reporting_password=__SEALED__\n")
    install.save(install.location(s, "release.json"), _record(s, "active"))
    events = []

    def report(_runner, state, verb, **kwargs):
        events.append(verb)
        if verb == "reporting":
            assert len(kwargs["report_password"]) == 64
        if verb == failure:
            raise CtlError("reporting failed")

    monkeypatch.setattr(install, "helper", report)
    monkeypatch.setattr(install.secrets, "preflight_reseal", lambda *_: None)
    monkeypatch.setattr(install.secrets, "need_db_password", lambda *_: "test-only")
    monkeypatch.setattr(install.secrets, "bundle_available", lambda *_: True)
    monkeypatch.setattr(install.secrets, "cmd_seal", lambda *_: events.append("seal") or 0)
    monkeypatch.setattr(release, "check_images", lambda *_: None)
    with pytest.raises(CtlError, match="reporting failed"):
        install.dbops.provision_db_accounts(runner)
    assert events == ["reporting", "seal"] + (
        ["sync-reporting"] if failure == "sync-reporting" else []
    )
    assert (s.conf_dir / ".db-provision-incomplete").exists()


def test_resume_interrupted_rollback_metadata_swap(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    current, previous = (install.location(s, f) for f in ("release.json", "previous.json"))
    install.save(current, _record(s, "active"))
    install.save(previous, _record(s, "older"))
    save = install.save

    def interrupt(path, record):
        if path == previous:
            raise OSError("metadata interrupted")
        save(path, record)

    monkeypatch.setattr(install, "save", interrupt)
    with pytest.raises(OSError, match="metadata interrupted"):
        install.command(runner, "rollback", [])
    assert maintenance.exists() and install.load(pending)["replaced"]["release"] == "active"
    assert events[-1] == "stop " + s.waf_pod
    monkeypatch.setattr(install, "save", save)
    assert install.command(runner, "finish-install", []) == 0
    assert install.load(previous)["release"] == "active"
    assert install.load(current)["release"] == "older"
    assert "replaced" not in install.load(current)


def test_mariadb_probe_timeout_bounds_both_calls(mk_runner, monkeypatch):
    runner = mk_runner("CARLOS_DB_ROOT_PASSWORD=test-only\n")
    calls = []
    run = runner.podman_user

    def probe(*args, **kwargs):
        calls.append(kwargs.get("timeout"))
        return run(*args, **kwargs)

    monkeypatch.setattr(runner, "podman_user", probe)
    install.wait_database(runner, timeout=3)
    assert len(calls) == 2 and all(0 < timeout <= 3 for timeout in calls)


def test_rewind_requires_new_verified_backup_before_writers(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    active = install.location(s, "release.json")
    install.save(active, _record(s, "active"))
    assert install.begin_restore(runner, "latest")
    install.complete_restore(s, rewound=True)

    def drill(_runner):
        assert maintenance.exists() and events[-1] == "validate"
        events.append("drill")
        if events.count("drill") == 1:
            raise CtlError("drill failed")
        return "b" * 64

    monkeypatch.setattr(install, "snapshot", drill)
    with pytest.raises(CtlError, match="drill failed"):
        install.command(runner, "finish-install", [])
    assert "open" not in events and install.load(pending)["rewound"]
    assert install.command(runner, "finish-install", []) == 0
    assert events[-1] == "open" and events.count("drill") == 2
    assert install.load(active)["recovery_snapshot"] == "b" * 64
    assert "migrate" not in events


def test_recovery_database_only_does_not_advance_checkpoint(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    state = dict(_record(s, "current"), action="restore", phase="restoring")
    install.save(pending, state)
    with pytest.raises(CtlError, match="fenced"):
        install.command(runner, "finish-install", ["--database-only"])
    install.save(maintenance, state)
    assert install.command(runner, "finish-install", ["--database-only"]) == 0
    assert events == ["database"]
    assert install.load(pending) == state and maintenance.is_file()
    monkeypatch.setattr(install.guard, "datadir_initialized", lambda *_: False)
    with pytest.raises(CtlError, match="initialized"):
        install.command(runner, "finish-install", ["--database-only"])
    assert events == ["database"]


@pytest.mark.parametrize("action", ["db-baseline", "upgrade"])
def test_explicit_first_adoption_after_restore(cutover, monkeypatch, action):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    install.save(
        pending,
        dict(
            _record(s, release.manifest()["release"]),
            phase="validated",
            action="upgrade",
            snapshot="a" * 64,
        ),
    )
    assert install.begin_restore(runner, "latest")
    install.complete_restore(s)
    monkeypatch.setattr(install, "snapshot", lambda *_: events.append("backup") or "b" * 64)
    assert install.command(runner, action, []) == 0
    assert events.index("backup") < events.index("migrate")
    assert install.load(install.location(s, "release.json"))["snapshot"] == "b" * 64


@pytest.mark.parametrize("requested,expected", [("a", "first"), ("b", "candidate")])
def test_maintenance_keeps_the_predecessor_snapshot(cutover, monkeypatch, requested, expected):
    runner, _, _, pending = cutover
    s = runner.settings
    active = install.location(s, "release.json")
    install.save(active, _record(s, "first"))
    assert install.command(runner, "upgrade", []) == 0
    monkeypatch.setattr(install, "snapshot", lambda *_: "b" * 64)
    assert install.command(runner, "db-apply-settings", []) == 0
    state = install.load(active)
    assert state["snapshot"] == "b" * 64
    assert state["predecessor"]["snapshot"] == "a" * 64
    assert install.begin_restore(runner, requested * 64)
    assert install.load(pending)["images"]["carlos"] == expected


@pytest.mark.parametrize("target", ["properties_file", "drugref_properties_file"])
def test_external_save_during_replacement_survives(mk_settings, monkeypatch, target):
    s = mk_settings("CARLOS_PROVINCE=on\n")
    for path in (s.properties_file, s.drugref_properties_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("site=first\n")
    changed = getattr(s, target)
    original = release.atomic_write

    def save(path, *args, **kwargs):
        if path == changed:
            path.write_text("site=edited\n")
        original(path, *args, **kwargs)

    monkeypatch.setattr(release, "atomic_write", save)
    with pytest.raises(CtlError, match="changed during conversion"):
        release.config_diff(s, apply=True)
    assert changed.read_text() == "site=edited\n"
    monkeypatch.setattr(release, "atomic_write", original)
    release.config_diff(s, apply=True)
    assert "site=edited\n" in changed.read_text()


def test_waf_token_consumed_once_or_expires_on_controller_exit(cutover):
    from carlos_ctl.pod_hooks import allow_waf

    runner, _, _, pending = cutover
    s = runner.settings
    testing = install.location(s, "testing")
    permit = s.run_secrets_dir / "start-waf"
    assert allow_waf(pending, permit)
    install.save(pending, {})
    assert not allow_waf(pending, permit)
    install.save(testing, {})
    with install.edge_start(runner):
        assert allow_waf(pending, permit)
        assert not allow_waf(pending, permit)
    install.save(testing, {})
    with pytest.raises(CtlError, match="condition did not run"), install.edge_start(runner):
        pass
    # Model SIGKILL by closing the last descriptor without unlinking the pipe.
    os.mkfifo(permit)
    fd = os.open(permit, os.O_RDWR | os.O_NONBLOCK)
    try:
        os.write(fd, b"1")
    finally:
        os.close(fd)
    assert permit.is_fifo() and not allow_waf(pending, permit)
    permit.unlink()
    permit.write_bytes(b"1")
    assert not allow_waf(pending, permit)


@pytest.mark.parametrize("no_restart", [False, True])
def test_rotation_reloads_core_and_retry_only_syncs_reporting(mk_runner, monkeypatch, no_restart):
    runner = mk_runner("CARLOS_PROVINCE=bc\n")
    s = runner.settings
    runner.script("podman", "ps", out=f"{s.app_pod}-db\n")
    for path in (s.properties_file, s.drugref_properties_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("db_username=carlos\ndb_password=original\n")
    install.save(install.location(s, "release.json"), _record(s, "active"))
    events = []

    def report(_runner, state, verb, **kwargs):
        events.append(verb)
        if verb == "sync-reporting" and events.count(verb) == 1:
            raise CtlError("failed grant sync")

    monkeypatch.setattr(install, "helper", report)
    monkeypatch.setattr(install.secrets, "preflight_reseal", lambda *_: None)
    monkeypatch.setattr(install.secrets, "need_db_password", lambda *_: "test-only")
    monkeypatch.setattr(install.secrets, "bundle_available", lambda *_: True)
    monkeypatch.setattr(install.secrets, "cmd_seal", lambda *_: events.append("seal") or 0)
    monkeypatch.setattr(release, "check_images", lambda *_: None)
    monkeypatch.setattr(install.dbops, "restart_app_and_waf", lambda *_: events.append("reload"))
    args = ["--no-restart"] if no_restart else []
    with pytest.raises(CtlError, match="db-sync-reporting"):
        install.secrets._rotate_db(runner, args)
    assert events == ["reporting", "seal", "sync-reporting"] + ([] if no_restart else ["reload"])
    marker = s.conf_dir / ".db-provision-incomplete"
    assert marker.exists()
    files = (
        s.properties_file,
        s.drugref_properties_file,
        s.exporter_mycnf_file,
        s.conf_dir / "restic/backup-db.env",
    )
    rotated = [p.read_bytes() for p in files]
    assert cli._dispatch("db-sync-reporting", [], runner) == 0
    assert events[-1] == "sync-reporting" and events.count("reporting") == 1
    assert not marker.exists() and [p.read_bytes() for p in files] == rotated
    marker.write_text("credential-store rewrite in progress\n")
    with pytest.raises(CtlError, match="core provisioning incomplete"):
        cli._dispatch("db-sync-reporting", [], runner)
    assert marker.exists()


@pytest.mark.parametrize("source", ["files", "sealed", "rebuilt"])
def test_recover_service_accounts_from_stores(mk_runner, monkeypatch, source):
    runner = mk_runner("CARLOS_PROVINCE=bc\n")
    s = runner.settings
    for path in (s.properties_file, s.drugref_properties_file, s.exporter_mycnf_file):
        path.parent.mkdir(parents=True, exist_ok=True)
    app = "db_username=carlos\ndb_password=clinical-key\ndb_reporting_password=report-key\n"
    drugref = "db_user=drugref\ndb_password=rx-key\n"
    backup = s.conf_dir / "restic/backup-db.env"
    saved = "BACKUP_DB_USER=backup\nBACKUP_DB_PASSWORD=db-backup-key\n"
    monkeypatch.setattr(install.secrets, "need_db_password", lambda *_: "test-only")
    monkeypatch.setattr(install.secrets, "bundle_available", lambda *_: source == "sealed")
    if source == "sealed":
        s.run_secrets_dir.mkdir(parents=True, exist_ok=True)
        (s.run_secrets_dir / "carlos-db.properties").write_text(app)
        (s.run_secrets_dir / "drugref-db.properties").write_text(drugref)
        app = "db_password=__SEALED__\ndb_reporting_password=__SEALED__\n"
        drugref = "db_password=__SEALED__\n"
        monkeypatch.setattr(install.secrets, "bundle_get", lambda *_: saved)
    elif source == "files":
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_text(saved)
    s.properties_file.write_text("db_reporting_username=carlos_report\n" + app)
    s.drugref_properties_file.write_text(drugref)
    s.exporter_mycnf_file.write_text("[client]\nuser = exporter\npassword = metrics-key\n")
    files = (s.properties_file, s.drugref_properties_file, s.exporter_mycnf_file)
    before = [p.read_bytes() for p in files]
    events = []

    def helper(_runner, state, verb, **kwargs):
        assert state["images"]["carlos"] == "restored"
        if verb == "reporting":
            assert kwargs["report_password"] == "report-key"
        events.append(verb)

    monkeypatch.setattr(install, "helper", helper)
    for _ in range(2):
        install.restore_accounts(runner, _record(s, "restored"))
        assert before == [p.read_bytes() for p in files]
        assert backup.exists() == (source != "sealed")
    assert events == ["reporting", "sync-reporting"] * 2
    payloads = [sql for sql in runner.stdins if "CREATE USER" in sql]
    assert len(payloads) == 2 and payloads[0] == payloads[1]
    for key in ("clinical-key", "rx-key", "metrics-key"):
        assert key in payloads[0] and not runner.called_with(key)
    if source == "rebuilt":
        assert backup.stat().st_mode & 0o777 == 0o600
        assert backup.read_text().split("BACKUP_DB_PASSWORD=")[1].strip() in payloads[0]
    else:
        assert "db-backup-key" in payloads[0]
    for login in ("carlos", "drugref", "backup", "exporter"):
        assert runner.called_with("mariadb", f"-u{login}")
    runner.script("mariadb", "-udrugref", rc=1)
    with pytest.raises(CtlError, match="account provisioning failed"):
        install.restore_accounts(runner, _record(s, "restored"))
    assert len(events) == 4


def test_restore_retries_accounts_without_replaying_data(cutover, monkeypatch):
    runner, events, maintenance, pending = cutover
    s = runner.settings
    install.save(install.location(s, "release.json"), _record(s, "active"))
    assert install.begin_restore(runner, "a" * 64)
    install.complete_restore(s, rewound=True)

    def accounts(_runner, state):
        assert maintenance.exists() and state["images"]["carlos"] == "active"
        events.append("accounts")
        if events.count("accounts") == 1:
            raise CtlError("credential unavailable")

    monkeypatch.setattr(install, "restore_accounts", accounts)
    monkeypatch.setattr(install, "snapshot", lambda *_: events.append("backup") or "b" * 64)
    with pytest.raises(CtlError, match="credential unavailable"):
        install.command(runner, "finish-install", [])
    assert maintenance.exists() and install.load(pending)["rewound"]
    assert "backup" not in events and "open" not in events
    assert install.command(runner, "finish-install", []) == 0
    assert events.count("accounts") == 2 and "migrate" not in events
    assert events.index("backup") < events.index("open")
