# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Run only inside the release helper, isolated from the host's carlos_ctl."""

import base64
import json
import os
import re
import subprocess
import sys
import xmlrpc.client
from pathlib import Path
from urllib.request import Request, urlopen

sys.path.insert(0, "/usr/lib/carlos-ctl")
from carlos_ctl import (
    cdsexport,
    cdsimport,
    cdsruntime,
    config,
    dbadopt,
    dbops,
    o19host,
    o19import,
    reporting,
    util,
)

STATE = Path(util.STATE)
DOCS = STATE / "CarlosDocument"
MANIFEST = json.loads(Path("/opt/carlos-release.json").read_text())


def configure(request):
    os.umask(0o077)
    # Passwords enter over stdin. Neither the image, argv nor pod inspect contains them.
    root = request["root"].replace("\\", "\\\\").replace('"', '\\"')
    if any(c in root for c in "\r\n\0"):
        util.die("invalid MariaDB credential")
    Path("/root/.my.cnf").write_text('[client]\npassword="' + root + '"\n')
    Path(util.ENV_FILE).write_text(
        "CARLOS_PROVINCE=%s\nCARLOS_DB_NAME=%s\n" % (request["province"], request["database"])
    )
    os.chown("/etc/carlos-emr", 0, 10001)
    props = Path(util.PROPERTIES)
    props.write_bytes(request["properties"].encode("latin1"))
    os.chown(props, 0, 10001)
    props.chmod(0o640)
    dbops.CONF_DIR = str(STATE / "bootstrap")
    Path(dbops.CONF_DIR).mkdir(mode=0o700, exist_ok=True)
    return config.load()


def sql(statement):
    cp = dbops.db_root(["-BN"], input=statement, capture_output=True)
    if cp.returncode:
        util.die("MariaDB maintenance statement failed")
    return cp.stdout.strip()


def tables(name):
    return set(
        sql(
            f"SELECT table_name FROM information_schema.tables WHERE table_schema='{name}'"
        ).splitlines()
    )


def preflight(s, adopting=False):
    db = s.db_name
    if db.lower() in {"mysql", "information_schema", "performance_schema", "sys", "drugref2"}:
        util.die("reserved database")
    live = tables(db)
    if not live:
        if any(tables(other) for other in {"oscar", "carlos"} - {db}):
            util.die("another clinical schema exists. Select it explicitly before continuing")
        return
    if "flyway_schema_history" not in live:
        if adopting:
            return
        util.die("untracked database. Review db-baseline --dry-run before explicit adoption")
    # An empty history on a populated legacy schema is not proof of ownership.
    locations = sql(
        f"SELECT script FROM {chr(96)}{db}{chr(96)}.flyway_schema_history WHERE success=1"
    )
    if not locations and len(live) > 1:
        util.die("missing migration history on a populated database")
    # Later BC migrations intentionally create some Ontario-origin tables.
    # The genesis table heuristic belongs to baseline adoption only.
    profiles = set(
        re.findall(r"^V1[.]0[.][12]__(on|bc)_(?:schema|data)[.]sql$", locations, flags=re.MULTILINE)
    )
    if profiles and profiles != {s.schema_province}:
        util.die("migration history contradicts the configured province")
    if "security" in live and not profiles and not adopting:
        # A V1.0.2 adoption stamp deliberately skips the genesis scripts.
        # Use the packaged province-specific forward migrations as evidence
        # once available. Before the first one, use the package adoption check.
        if (
            sql(
                f"SELECT COUNT(*) FROM {chr(96)}{db}{chr(96)}.flyway_schema_history "
                "WHERE success=1 AND type='BASELINE' AND version='1.0.2'"
            )
            != "1"
        ):
            util.die("unrecognized Flyway history. Check the configured clinical database")
        files = {
            p: {f.name for f in (Path(dbadopt.MIGRATION_ROOT) / p).glob("V*.sql")}
            for p in ("on", "bc")
        }
        other = "bc" if s.schema_province == "on" else "on"
        scripts = set(locations.splitlines())
        if scripts & (files[other] - files[s.schema_province]):
            util.die("adopted migration history contradicts the configured province")
        if not scripts & (files[s.schema_province] - files[other]):
            dbadopt.check_schema_province(dbadopt.live_schema(dbops, db), s.schema_province)


def seed_drugref():
    existing = tables("drugref2")
    marker = STATE / "seeding-drugref"
    if not existing:
        marker.touch()
        directory = Path(util.SHARE) / "schema/drugref"
        files = [directory / "development-drugref.sql", *sorted(directory.glob("2*-drugref-*.sql"))]
        for path in files:
            with path.open("rb") as stream:
                subprocess.run(
                    [
                        "mariadb",
                        "--protocol=socket",
                        "--user=root",
                        "--default-character-set=utf8mb4",
                        "drugref2",
                    ],
                    stdin=stream,
                    check=True,
                    stderr=subprocess.DEVNULL,
                )
        for name in sql(
            "SELECT table_name FROM information_schema.tables WHERE "
            "table_schema='drugref2' AND engine <> 'InnoDB'"
        ).splitlines():
            if not re.fullmatch("[A-Za-z0-9_]+", name):
                util.die("unexpected DrugRef identifier")
            sql(f"ALTER TABLE drugref2.{name} ENGINE=InnoDB")
        sql(
            "CREATE TABLE drugref2._carlos_seed_complete (loaded_at DATETIME NOT NULL) "
            "ENGINE=InnoDB; INSERT INTO drugref2._carlos_seed_complete VALUES (NOW());"
        )
    elif marker.exists():
        if (
            "_carlos_seed_complete" not in existing
            or sql("SELECT EXISTS(SELECT 1 FROM drugref2._carlos_seed_complete)") != "1"
        ):
            util.die("interrupted DrugRef seed. Inspect and recover before resuming")
    elif "_carlos_seed_complete" not in existing:
        util.warn("preserving existing DrugRef database without a completion marker")
    for table in ("cd_drug_product", "cd_drug_search"):
        if sql(f"SELECT EXISTS(SELECT 1 FROM drugref2.{table})") != "1":
            util.die("missing DrugRef data")
    marker.unlink(missing_ok=True)


def validate(s):
    if dbops.run_flyway("validate"):
        return 1
    if (
        sql(
            f"SELECT version FROM {chr(96)}{s.db_name}{chr(96)}.flyway_schema_history "
            "WHERE success=1 ORDER BY installed_rank DESC LIMIT 1"
        )
        != MANIFEST["schema"]
    ):
        util.die("unexpected migration level")
    verdicts = reporting.check_lines(s.db_name, dbops.db_root)
    for status, message in verdicts:
        print(status, message)
    return int(not verdicts or any(v == "bad" for v, _ in verdicts))


def migrate(s, demo):
    preflight(s)
    for name in (s.db_name, "drugref2"):
        sql(
            f"CREATE DATABASE IF NOT EXISTS {chr(96)}{name}{chr(96)} CHARACTER SET utf8mb4 "
            "COLLATE utf8mb4_general_ci"
        )
    password = util.prop_unescape(util.prop_get(util.PROPERTIES, reporting.PASSWORD_KEY) or "")
    if not password or password == "__SEALED__":
        util.die("reporting credential unavailable")
    sql("SET SESSION sql_log_bin=0;\n" + reporting.account_sql(password))
    if dbops.run_flyway("migrate"):
        return 1
    if dbops.cmd_bootstrap_admin([]):
        return 1
    seed_drugref()
    if demo and dbops.cmd_demo_data([]):
        return 1
    return validate(s)


def probe(token):
    if not re.fullmatch("[0-9a-f]{64}", token):
        util.die("invalid renderer configuration")
    # Exercise two checkouts. An exhausted pool can pass the first lookup.
    with xmlrpc.client.ServerProxy("http://127.0.0.1:8180/drugref2/DrugrefService") as server:
        for _ in range(2):
            result = server.list_search_element3("ASA")
            if not result or "None found" in str(result):
                util.die("DrugRef search failed")
    print("DrugRef ASA lookup passed", flush=True)
    driver = "http://127.0.0.1:9515/" + token + "/session"

    def call(url, data=None):
        req = Request(
            url,
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Content-Type": "application/json"},
            method="POST" if data is not None else "DELETE",
        )
        with urlopen(req, timeout=45) as response:
            return json.load(response)["value"]

    session = call(
        driver,
        {
            "capabilities": {
                "alwaysMatch": {
                    "browserName": "chrome",
                    "goog:chromeOptions": {"args": ["--headless=new", "--disable-dev-shm-usage"]},
                }
            }
        },
    )
    endpoint = driver + "/" + session["sessionId"]
    try:
        call(endpoint + "/url", {"url": "data:text/html,<p>CARLOS</p>"})
        if not base64.b64decode(call(endpoint + "/print", {}), validate=True).startswith(b"%PDF-"):
            util.die("renderer returned invalid data")
    finally:
        call(endpoint)
    print("Chromium PDF print passed")
    return 0


class PodHost(o19host.Host):
    """The host controller owns the maintenance fence and verified snapshot."""

    def __init__(self, snapshot):
        self.snapshot = snapshot

    def backup_configured(self):
        return bool(self.snapshot)

    def pre_import_backup(self):
        return bool(self.snapshot), self.snapshot

    def app_running_refusal(self):
        return None  # Only dispatched from the database-only pod.


def main(request):
    verb, args = request["verb"], request["args"]
    if verb == "probe":
        return probe(request["token"])
    s = configure(request)
    if verb not in ("import-o19", "o19-preflight", "info", "validate"):
        if (STATE / "o19-import/state.json").exists():
            subprocess.run(["/usr/lib/carlos-emr/carlos-emr-o19-guard"], check=True)
    if verb == "settings":
        if (
            sql(
                "SELECT @@sql_mode='', @@log_bin, @@collation_server='utf8mb4_general_ci', "
                "@@innodb_page_size IN (16384,32768)"
            )
            != "1\t1\t1\t1"
        ):
            util.die("verify MariaDB sql_mode, binary log, collation and existing page size")
        return 0
    if verb == "preflight":
        preflight(s)
        return 0
    if verb == "migrate":
        return migrate(s, request["demo"])
    if verb == "reporting":
        password = request["report_password"]
        # Rotation supplies a new random hex value. Recovery may reuse an
        # operator-selected value from the matching properties file.
        if not re.fullmatch("[a-f0-9]{64}", password):
            raw = util.prop_get(util.PROPERTIES, reporting.PASSWORD_KEY) or ""
            stored = util.prop_unescape(raw)
            if not stored or stored == "__SEALED__" or password != stored:
                util.die("reporting credential unavailable")
        sql("SET SESSION sql_log_bin=0;\n" + reporting.account_sql(password))
        return 0
    if verb == "sync-reporting":
        if not reporting.sync_grants(s.db_name, dbops.db_root):
            util.die("reporting grant synchronization failed")
        return validate(s)
    if verb == "validate":
        return validate(s)
    if verb in ("info", "repair"):
        return dbops.run_flyway(verb)
    if verb == "db-baseline":
        preflight(s, adopting=True)
        return dbadopt.cmd_db_baseline(args)
    if verb == "bootstrap-admin":
        return dbops.cmd_bootstrap_admin(args)
    if verb == "demo-data":
        return dbops.cmd_demo_data(args)
    if verb in ("cds-import", "cds-export"):
        os.chown("/exchange", 0, 10001)
        os.chmod("/exchange", 0o750)
        for name in ("in", "out", "staging"):
            directory = Path("/exchange") / name
            directory.mkdir(mode=0o700, exist_ok=True)
            if directory.is_symlink():
                util.die("refusing a symlinked exchange directory")
            os.chown(directory, 10001, 10001)
        # Host validates the sudo identity against its passwd database. Keep
        # packaged ticket generation, runuser, provider checks and Java verifier.
        cdsruntime.operator = lambda: tuple(request["operator"])
        return (cdsimport.cmd_cds_import if verb == "cds-import" else cdsexport.cmd_cds_export)(
            args
        )
    if verb in ("import-o19", "o19-preflight"):
        o19import.HOST = PodHost(request.get("snapshot"))
        status = (
            o19import.cmd_import_o19 if verb == "import-o19" else o19import.cmd_o19_preflight
        )(args)
        if verb == "import-o19" and status == 0:
            subprocess.run(["/usr/lib/carlos-emr/carlos-emr-o19-guard"], check=True)
        return status
    util.die("unknown release action")


if __name__ == "__main__":
    try:
        sys.exit(main(json.load(sys.stdin)))
    except Exception as error:
        # Never dump the request, SQL stream, token URL or credentials.
        util.die(f"release operation failed ({type(error).__name__})")
