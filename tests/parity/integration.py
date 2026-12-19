# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Disposable, rootless, network-isolated deployment using the real role templates.

Run with sudo as documented. No existing instance, bind port, database or credential
is used. An optional local image prefix is for developers testing existing builds.
"""

import argparse
import base64
import hashlib
import json
import os
import pwd
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import services
from carlos_ctl import dbops, edge, install, podspec, release
from carlos_ctl.config import Settings
from carlos_ctl.runner import Runner
from carlos_ctl.util import CtlError, native_password_hash

HERE = Path(__file__).parent
ROLE = ROOT / "ansible/roles/carlos_podman"


def fixture(runner, options):
    s = runner.settings
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    defaults.update(
        carlos_edge_net_name=s.edge_net_name,
        carlos_net_name=s.net_name,
        carlos_obs_pod=s.obs_pod,
        carlos_billing_province=s.get("CARLOS_PROVINCE").upper(),
        carlos_emr_home=str(s.emr_home),
        carlos_obs_enabled=False,
        carlos_db_socket_dir=str(s.db_socket_dir),
        carlos_db_secret=s.db_secret,
        carlos_app_pod=s.app_pod,
        carlos_instance=s.instance,
        carlos_run_secrets_dir=str(s.run_secrets_dir),
        carlos_encryption_secret_key=base64.b64encode(os.urandom(32)).decode(),
        carlos_db_root_password=s.get("CARLOS_DB_ROOT_PASSWORD"),
        carlos_tomcat_keystore_password=secrets.token_hex(24),
        carlos_tomcat_truststore_password=secrets.token_hex(24),
        carlos_pin_encrypted_effective="no",
        carlos_java_xms="256m",
        carlos_java_xmx="2g",
        carlos_drugref_java_xms="128m",
        carlos_drugref_java_xmx="512m",
        carlos_db_mem_limit="2Gi",
        carlos_mem_limit="4Gi",
        carlos_drugref_mem_limit="1Gi",
    )
    if options.db_image:
        defaults["carlos_db_image"] = options.db_image
    j = jinja2.Environment(undefined=jinja2.StrictUndefined)
    j.filters.update(bool=bool, basename=os.path.basename, ternary=lambda c, x, y: x if c else y)

    def render(name):
        return (
            j.from_string((ROLE / "templates" / (name + ".j2")).read_text()).render(**defaults)
            + "\n"
        )

    if options.services:
        services.configure(defaults, j, options.service_prefix)
    spec = yaml.safe_load(render("carlos-app.yaml"))
    credential = services.include(runner, spec, defaults, render) if options.services else None
    spec["spec"]["hostAliases"] = [{"ip": "127.0.0.1", "hostnames": [s.app_pod]}]
    for volume in spec["spec"]["volumes"]:
        if "hostPath" in volume:
            path = Path(volume["hostPath"]["path"])
            if not path.is_relative_to(s.run_secrets_dir):
                path.relative_to(s.emr_home)
            path.mkdir(parents=True, exist_ok=True)
    for name in ("drugref", "tomcat", "mariadb", "waf"):
        shutil.copytree(ROOT / "conf" / name, s.conf_dir / name, dirs_exist_ok=True)
    (s.conf_dir / "tomcat/resolv.conf").write_text("nameserver 127.0.0.1\n")
    cnf = s.conf_dir / "mariadb/zz-carlos.cnf"
    with cnf.open("a") as stream:
        stream.write("\n[mysqld]\ninnodb_buffer_pool_size=256M\ninnodb_log_file_size=64M\n")
    s.properties_file.write_text(render("carlos.properties"))
    s.drugref_properties_file.write_text(render("drugref2.properties"))
    s.rendered_yaml.write_text(yaml.safe_dump(spec))
    s.rendered_waf_yaml.write_text((ROLE / "templates/carlos-waf.yaml.j2").read_text())
    for path in s.emr_home.rglob("*"):
        if path.is_file():
            path.chmod(0o644)
    for path in [s.emr_home, *s.emr_home.rglob("*"), *s.run_secrets_dir.rglob("*")]:
        shutil.chown(path, s.service_user, pwd.getpwnam(s.service_user).pw_gid)
    if options.services:
        (s.conf_dir / "waf/certs/privkey.pem").chmod(0o600)
        caddy = s.conf_dir / "caddy/Caddyfile"
        caddy.chmod(0o600)
        runner.podman_user(["unshare", "chown", "10013:10013", str(caddy)], check=True)
    return credential


def restore_drill(runner, state):
    """Exercise the upgrade gate with a disposable encrypted local repository."""
    s = runner.settings
    doc = s.document_store / "carlos/document/restore-fixture.txt"
    doc.parent.mkdir(exist_ok=True, parents=True)
    doc.write_text("test document for the restore drill")
    env = s.conf_dir / "restic/restic.env"
    env.write_text(
        f"RESTIC_REPOSITORY={s.emr_home}/backup/test-repository\n"
        f"RESTIC_PASSWORD={secrets.token_hex(24)}\n"
    )
    env.chmod(0o600)
    for file in (doc, doc.parent, doc.parent.parent, env):
        shutil.chown(file, s.service_user, pwd.getpwnam(s.service_user).pw_gid)
    with install.release_lock(s, "upgrade", []):
        pending = install.location(s, "pending.json")
        install.save(pending, dict(state, action="upgrade", existing=True))
        install.snapshot(runner)
        pending.unlink()
    print("Full restic backup and restore drill passed", flush=True)


def run(runner, options):
    s = runner.settings
    pod = runner.podman_user
    credential = fixture(runner, options)
    if options.prefix:
        images = {name: f"{options.prefix}-{name}:v1" for name in release.TARGETS}
        images.update(
            {name + "_id": release.image_id(runner, images[name]) for name in release.TARGETS}
        )
    else:
        images = release.build(runner)
    release.check_images(runner, images)
    state = {"images": images}
    edge.install_policy(runner, images)
    release.config_diff(s, apply=True)
    spec = podspec.read(s)

    def sql(statement):
        return pod(
            ["exec", "-i", "-e", "MYSQL_PWD", s.app_pod + "-db", "mariadb", "-uroot", "-BN"],
            input_text=statement,
            env={"MYSQL_PWD": s.get("CARLOS_DB_ROOT_PASSWORD")},
            check=True,
            capture=True,
        ).stdout

    def compare():
        actual = sql((HERE / "evidence.sql").read_text()).encode()
        expected = json.loads((HERE / "reference.json").read_text())[release.province(s)]
        if hashlib.sha256(actual).hexdigest() != expected["sha256"]:
            raise CtlError("Debian database comparison failed")
        print(
            f"{release.province(s)} matched all {expected['rows']} Debian evidence rows", flush=True
        )

    def start(data):
        pod(["kube", "play", "--network", "none", "-"], input_text=yaml.safe_dump(data), check=True)
        install.wait_database(runner, 180)

    def stop():
        pod(["pod", "stop", "--time", "90", s.app_pod], check=True)
        pod(["pod", "rm", s.app_pod], check=True)

    if pod(["pod", "exists", s.app_pod]).returncode != 1:
        raise CtlError("test pod name unavailable")
    if pod(["secret", "exists", s.db_secret]).returncode != 1:
        raise CtlError("test secret name unavailable")
    bootstrap = native_password_hash(s.get("CARLOS_DB_ROOT_PASSWORD")).encode()
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": s.db_secret},
        "data": {"mariadb-root-password-hash": base64.b64encode(bootstrap).decode()},
    }
    pod(["kube", "play", "-"], input_text=yaml.safe_dump(secret), check=True)
    try:
        start(podspec.database_only(spec))
        install.helper(runner, state, "preflight")
        if not dbops.provision_db_accounts(runner):
            raise CtlError("database users failed")
        install.helper(runner, state, "migrate")
        compare()
        if options.suite in ("all", "restore"):
            restore_drill(runner, state)
        if options.suite in ("all", "upgrade"):
            key = s.data_dir / "release-state/bootstrap/initial-admin.txt"
            before = key.read_bytes()
            sql(
                "CREATE TABLE drugref2.parity_site_setting (flag INT); "
                "INSERT INTO drugref2.parity_site_setting VALUES(7)"
            )
            # Model a crash just after the committed seed and before unlink.
            marker = s.data_dir / "release-state/seeding-drugref"
            marker.touch()
            install.helper(runner, state, "migrate")
            if marker.exists():
                raise CtlError("completed DrugRef seed still marked as interrupted")
            if (
                before != key.read_bytes()
                or sql("SELECT flag FROM drugref2.parity_site_setting").strip() != "7"
            ):
                raise CtlError("repeat provisioning lost administrator or site data")
            sql("DROP TABLE drugref2.parity_site_setting")
            active = install.location(s, "release.json")
            install.save(
                active,
                dict(state, province=release.province(s), database=dbops.require_db_identifier(s)),
            )
            old = release.values(s.properties_file.read_text())["db_reporting_password"]
            if not dbops.provision_db_accounts(runner):
                raise CtlError("managed account rotation failed")
            if old == release.values(s.properties_file.read_text())["db_reporting_password"]:
                raise CtlError("reporting password was not rotated")
            rotated = s.properties_file.read_bytes(), s.drugref_properties_file.read_bytes()
            install.command(runner, "db-sync-reporting", [])
            if rotated != (s.properties_file.read_bytes(), s.drugref_properties_file.read_bytes()):
                raise CtlError("reporting retry changed the application credentials")
            print("Managed account rotation and reporting-only retry passed", flush=True)
            compare()
        if options.suite in ("all", "restore"):
            # The fixture has no patient data. Restore to an isolated schema in the same pod.
            sql("CREATE DATABASE parity_restore")
            pod(
                [
                    "exec",
                    "-e",
                    "MYSQL_PWD",
                    s.app_pod + "-db",
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    "mariadb-dump -uroot --single-transaction carlos flyway_schema_history security "
                    "| mariadb -uroot parity_restore",
                ],
                env={"MYSQL_PWD": s.get("CARLOS_DB_ROOT_PASSWORD")},
                check=True,
            )
            for table in ("flyway_schema_history", "security"):
                if (
                    sql(f"CHECKSUM TABLE parity_restore.{table}").split("\t")[1]
                    != sql(f"CHECKSUM TABLE carlos.{table}").split("\t")[1]
                ):
                    raise CtlError(f"restore mismatch in {table}")
            sql("DROP DATABASE parity_restore")
            # A rebuilt host has no service accounts, since the dump omits mysql.
            # Exercise the exact recovery path before starting the writers.
            files = (s.properties_file, s.drugref_properties_file, s.exporter_mycnf_file)
            credentials = [p.read_bytes() for p in files]
            sql("SET SESSION sql_log_bin=0; DROP USER " + ", ".join(
                f"'{account}'@'{host}'"
                for account in ("carlos", "drugref", "exporter", "carlos_report", "backup")
                for host in ("localhost", "127.0.0.1")
                if account != "backup" or host == "localhost"
            ))
            # The unsealed backup credential is excluded from the files tier.
            (s.conf_dir / "restic/backup-db.env").unlink()
            install.restore_accounts(runner, state)
            if [p.read_bytes() for p in files] != credentials:
                raise CtlError("restoring accounts changed the saved credentials")
            compare()
            print("Restored service accounts and reporting grants without migrations", flush=True)
        stop()
        podspec.render(s, images)
        start(yaml.safe_load(s.rendered_yaml.read_text()))
        for _ in range(120):
            cp = pod(
                [
                    "exec",
                    s.app_pod + "-carlos",
                    "curl",
                    "-fsS",
                    "--max-time",
                    "5",
                    "-o",
                    "/dev/null",
                    "http://127.0.0.1:8080/carlos/",
                ],
                quiet=True,
            )
            if cp.returncode == 0:
                break
            time.sleep(3)
        else:
            raise CtlError("CARLOS login page unavailable")
        for directory in ("document", "incomingdocs", "billing/invoices", "fax-incoming"):
            if not (s.document_store / "carlos" / directory).is_dir():
                raise CtlError("incomplete document skeleton")
        if credential:
            services.check(runner, credential)
        install.helper(runner, state, "probe")
        install.helper(runner, state, "validate")
        compare()
    except Exception:
        pod(["ps", "-a", "--filter", "pod=" + s.app_pod])
        raise
    finally:
        if pod(["pod", "exists", s.app_pod]).returncode == 0:
            pod(["pod", "rm", "-f", s.app_pod], check=True)
        pod(["secret", "rm", s.db_secret], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("province", choices=["on", "bc"])
    parser.add_argument(
        "--suite", choices=["all", "install", "upgrade", "restore", "clinical"], default="all"
    )
    parser.add_argument("--user", default=os.environ.get("SUDO_USER"))
    parser.add_argument("--prefix")
    parser.add_argument("--db-image")
    parser.add_argument("--restic-image")
    parser.add_argument("--services", action="store_true")
    parser.add_argument("--service-prefix")
    opts = parser.parse_args()
    if os.geteuid() or not opts.user or not pwd.getpwnam(opts.user).pw_uid:
        sys.exit("use sudo with a non-root Podman user")
    with (
        tempfile.TemporaryDirectory(prefix="carlos-parity-") as folder,
        tempfile.TemporaryDirectory(prefix="carlos-parity-", dir="/run") as runtime,
    ):
        shutil.chown(runtime, opts.user, pwd.getpwnam(opts.user).pw_gid)
        settings = Settings(
            {
                "EMR_HOME": folder,
                "INSTANCE": "parity" + secrets.token_hex(4),
                "SERVICE_USER": opts.user,
                "CARLOS_RUN_SECRETS_DIR": runtime,
                "CARLOS_PROVINCE": opts.province,
                "CARLOS_DB_ROOT_PASSWORD": secrets.token_hex(32),
                **({"DB_IMAGE": opts.db_image} if opts.db_image else {}),
                **({"RESTIC_IMAGE": opts.restic_image} if opts.restic_image else {}),
            }
        )
        run(Runner(settings), opts)
