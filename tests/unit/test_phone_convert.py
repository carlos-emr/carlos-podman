# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Container-side, offline conversion and the handoff from SQL-only migration."""

import json
from unittest.mock import patch

import pytest

from carlos_ctl import cli, dbops
from carlos_ctl.util import CtlError

PASSWORD = "synthetic-db-password"
MAIN = "io.github.carlos_emr.carlos.phone.conversion.PhoneNumberConversionCli"
WEB = "/usr/local/tomcat/webapps/carlos/WEB-INF"
REPORT = {
    "mode": "convert", "route": "container-image", "runId": 1234,
    "changed": 7, "notStored": 0, "sevenDigit": 2, "zerosOrX": 1, "clinicSql": 0,
    "byKind": {"left": 0, "text-moved": 3, "unexpected": "synthetic note"},
    "skipped": [{"field": "synthetic value"}],
}


@pytest.fixture
def runtime(mk_runner):
    runner = mk_runner(
        f"INSTANCE=unit\nCARLOS_DB_ROOT_PASSWORD={PASSWORD}\n"
        "CARLOS_DB_NAME=chart\nCARLOS_IMAGE=localhost/synthetic:dev\n"
    )
    runner.script("podman", "ps", out="unit-app-db\nunit-app-drugref\n")
    runner.script(MAIN, out=json.dumps(REPORT))
    return runner


@pytest.mark.parametrize("dry", [False, True])
def test_launch_in_same_network_with_environment_only(runtime, dry, capsys):
    mode = "dry-run" if dry else "convert"
    runtime.script(MAIN, out=json.dumps(dict(REPORT, mode=mode)))
    args = ["--db", "chart-2", "--dry-run", "--local-area-code", "604"] if dry else []
    assert cli._gating("phone-convert", args) == (True, True)
    with patch.object(runtime, "podman_user", wraps=runtime.podman_user) as run:
        assert cli._dispatch("phone-convert", args, runtime) == 0
    probe, launch = run.call_args_list[-2:]
    assert f"{WEB}/classes/{MAIN.replace('.', '/')}.class" in probe.args[0]
    assert "env" not in probe.kwargs
    argv = launch.args[0]
    assert argv[:2] == ["run", "--rm"]
    assert "--pull=never" in argv and "--no-healthcheck" in argv
    assert "container:unit-app-db" in argv
    assert "localhost/synthetic:dev" in argv
    assert f"{WEB}/classes:{WEB}/lib/*" in argv
    assert argv[argv.index(MAIN):] == [MAIN, mode, "--route", "container-image"] + (
        ["--local-area-code", "604"] if dry else []
    )
    assert launch.kwargs["capture"]
    expected = {
        "FLYWAY_PASSWORD": PASSWORD, "FLYWAY_USER": "root",
        "FLYWAY_URL": "jdbc:mariadb://127.0.0.1:3306/" + ("chart-2" if dry else "chart"),
    }
    assert launch.kwargs["env"] == expected
    for name in expected:
        assert argv[argv.index(name) - 1] == "--env"
    assert PASSWORD not in str(runtime.calls)
    output = json.loads(capsys.readouterr().out)
    assert output["changed"] == 7 and output["sevenDigit"] == 2
    assert output["skipped"] == 1
    assert "synthetic" not in str(output)
    assert "runId" not in output


@pytest.mark.parametrize("args", [
    ["--local-area-code", "211"], ["--local-area-code", "911"],
    ["--local-area-code", "123"], ["--local-area-code", "60a"],
    ["--local-area-code"], ["--db"], ["--db", "--dry-run"], ["--db", "test?arg"],
    ["--dry-run", "--dry-run"], ["--db", "db1", "--db", "db2"], ["--dryrun"],
])
def test_invalid_options_do_not_run(runtime, args):
    with pytest.raises(CtlError):
        dbops.cmd_phone_convert(runtime, args)
    assert not runtime.calls


@pytest.mark.parametrize("names,rc", [
    ("unit-app-db\nunit-app-carlos\n", 0), ("other-app-db\n", 0), ("unit-app-db\n", 125),
])
def test_require_stopped_app_and_running_database(runtime, names, rc):
    runtime.script("podman", "ps", out=names, rc=rc)
    with pytest.raises(CtlError):
        dbops.cmd_phone_convert(runtime, ["--dry-run"])
    assert not runtime.called_with("podman", "run")


def test_old_image_refused_before_credentialed_run(runtime):
    runtime.script("/usr/bin/test", rc=1)
    with pytest.raises(CtlError, match="image has no phone conversion"):
        dbops.cmd_phone_convert(runtime, [])
    assert not runtime.called_with("FLYWAY_PASSWORD")


def test_missing_password_stops_before_any_launch(mk_runner):
    runner = mk_runner()
    runner.script("podman", "ps", out="carlos-app-db\n")
    with pytest.raises(CtlError, match="CARLOS_DB_ROOT_PASSWORD"):
        dbops.cmd_phone_convert(runner, [])
    assert not runner.called_with("podman", "run")


@pytest.mark.parametrize("rc,output", [
    (1, json.dumps(REPORT)), (2, "synthetic note"), (0, "synthetic note"), (0, "[]"),
    (0, json.dumps(dict(REPORT, changed="synthetic note"))),
    (0, json.dumps(dict(REPORT, route="other"))),
    (0, json.dumps(dict(REPORT, mode="dry-run"))),
    (0, json.dumps(dict(REPORT, changed=True))),
])
def test_failed_or_malformed_report_never_echoed(runtime, capsys, rc, output):
    runtime.script(MAIN, rc=rc, out=output)
    with pytest.raises(CtlError) as failure:
        dbops.cmd_phone_convert(runtime, [])
    assert "synthetic" not in str(failure.value)
    assert capsys.readouterr() == ("", "")


def test_remind_only_after_successful_phone_sql(runtime, tmp_path, capsys):
    earlier = tmp_path / "V1.0.59.710__other.sql"
    sql = tmp_path / "V1.0.59.71__phone_number_columns_and_archive.sql"
    earlier.touch()
    sql.touch()
    dbops.cmd_db_migrate(runtime, [str(earlier)])
    assert "phone-convert" not in capsys.readouterr().out
    runtime.script("podman", "exec", rc=1)
    with pytest.raises(CtlError):
        dbops.cmd_db_migrate(runtime, [str(sql)])
    assert "phone-convert" not in capsys.readouterr().out
    runtime.script("podman", "exec", rc=0)
    dbops.cmd_db_migrate(runtime, ["--db", "chart2", str(sql)])
    message = capsys.readouterr().out
    assert "V1.0.59.72" in message and "carlos-ctl phone-convert --db chart2" in message
    assert not runtime.called_with("podman", "run")
    dbops.cmd_db_migrate(runtime, ["--db", "chart$archive", str(sql)])
    assert "phone-convert --db 'chart$archive'" in capsys.readouterr().out


def test_adoption_sql_reminder_is_not_duplicated(runtime, tmp_path, capsys):
    sql = tmp_path / "V1.0.59.71__phone_number_columns_and_archive.sql"
    adopted = tmp_path / "V1.0.59.71.1__complete_adopted_phone_columns.sql"
    sql.touch()
    adopted.touch()
    for files in ([str(adopted)], [str(sql), str(adopted)]):
        dbops.cmd_db_migrate(runtime, files)
        assert capsys.readouterr().out.count("carlos-ctl phone-convert") == 1
