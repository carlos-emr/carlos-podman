# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Contract between the Debian payload, maintenance pod, and existing host tooling."""

import hashlib
import json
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


@pytest.mark.parametrize("verb", sorted(install.WRITES | {"db-migrate", "cert", "waf"}))
def test_locking(verb):
    assert cli._gating(verb, []) == (True, True)


def test_maintenance_excludes_scheduled_backup(mk_settings):
    s = mk_settings()
    with install.release_lock(s, "backup", ["docs"]):
        with install.release_lock(s, "backup", ["binlogs"]):
            with pytest.raises(CtlError), install.release_lock(s, "upgrade", []):
                pytest.fail("overlapping maintenance")
    with install.release_lock(s, "install", []):
        with pytest.raises(CtlError), install.release_lock(s, "backup", ["full"]):
            pytest.fail("backup ran during maintenance")


def test_skip_is_not_a_backup(monkeypatch, mk_runner):
    runner = mk_runner()
    monkeypatch.setattr(install.backup, "cmd_backup", lambda *_: 0)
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
    managed = podspec.managed(pod, dict.fromkeys(release.TARGETS, "local"), tmp_path)
    full = {c["name"]: c for c in managed["spec"]["containers"]}
    assert set(full) == {"carlos", "drugref", "renderer", "db", "vmagent", "mysqld-exporter"}
    assert set(v["name"] for v in full["renderer"]["volumeMounts"]) == {
        "renderer-prefix",
        "renderer-scratch",
    }
    assert full["renderer"]["securityContext"]["runAsNonRoot"]
    assert "ports" not in full["renderer"]
    assert "--no-sandbox" not in yaml.safe_dump(managed)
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


@pytest.mark.parametrize("province", ["on", "bc"])
def test_failed_backup_and_failed_probe_are_resumable(mk_runner, monkeypatch, province):
    runner = mk_runner(f"CARLOS_PROVINCE={province}\n")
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
    monkeypatch.setattr(release, "config_diff", lambda *a, **k: events.append("config"))
    monkeypatch.setattr(install.edge, "install_policy", lambda *_: None)
    monkeypatch.setattr(podspec, "render", lambda *_: None)
    monkeypatch.setattr(lifecycle2, "_wait_container_healthy", lambda *_: True)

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
    assert events == ["database", "preflight", "backup"]
    assert maintenance.exists() and pending.exists()
    with pytest.raises(CtlError, match="print failed"):
        install.command(runner, "finish-install", [])
    assert maintenance.exists() and install.load(pending)["phase"] == "validated"
    assert "open" not in events and events[-1] == "stop " + s.waf_pod
    assert install.command(runner, "finish-install", []) == 0
    assert events[-1] == "open" and events.count("migrate") == 1
    assert events.count("backup") == 2 and events.count("probe") == 2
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
