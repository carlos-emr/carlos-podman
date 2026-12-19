# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Live checks of the role's WAF and monitoring components on isolated loopback."""

import base64
import json
import secrets
import time

import bcrypt
import yaml

from carlos_ctl.util import CtlError


def configure(defaults, jinja, prefix):
    defaults.update(
        carlos_obs_enabled=True,
        carlos_obs_pod="127.0.0.1",
        carlos_bind_ip="127.0.0.1",
        carlos_server_name="localhost",
        carlos_waf_pod="test-waf",
        carlos_https_publish_port=18443,
        carlos_obs_http_password_effective=secrets.token_hex(24),
    )
    if prefix:
        for name in ("caddy", "waf", "mysqld_exporter", "vmagent", "victoriametrics"):
            defaults[f"carlos_{name}_image"] = f"{prefix}-{name}:latest"
    jinja.filters.update(
        union=lambda x, y: sorted(set(x) | set(y)),
        difference=lambda x, y: sorted(set(x) - set(y)),
        to_json=json.dumps,
        b64encode=lambda s: base64.b64encode(s.encode()).decode(),
    )
    defaults["carlos_waf_ssl_ciphers"] = jinja.from_string(
        defaults["carlos_waf_ssl_ciphers"]
    ).render(**defaults)


def include(runner, spec, defaults, render):
    """Run selected services in one isolated test pod. No host metrics or journal mounts."""
    s = runner.settings
    password = secrets.token_hex(24)
    defaults["carlos_log_view_hash"] = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    defaults["carlos_app_pod"] = "localhost"
    waf = yaml.safe_load(render("carlos-waf.yaml"))["spec"]
    obs = yaml.safe_load(render("carlos-obs.yaml"))["spec"]
    target = spec["spec"]
    for source in (waf, obs):
        target["initContainers"].extend(source["initContainers"])
        for ctr in source["containers"]:
            if ctr["name"] in ("waf", "victoria-metrics", "logview"):
                ctr.pop("ports", None)
                target["containers"].append(ctr)
        required = {
            m["name"]
            for c in target["initContainers"] + target["containers"]
            for m in c["volumeMounts"]
        }
        existing = {v["name"] for v in target["volumes"]}
        target["volumes"].extend(v for v in source["volumes"] if v["name"] in required - existing)
    # Test-only store credential mounted in the same place as the role's secret.
    auth = s.emr_home / "obs-auth"
    auth.mkdir()
    (auth / "password").write_text(defaults["carlos_obs_http_password_effective"])
    volume = next(v for v in target["volumes"] if v["name"] == "obs-http-auth")
    volume.pop("secret")
    volume["hostPath"] = {"path": str(auth), "type": "Directory"}
    for name, template in (("vmagent", "scrape.yml"), ("caddy", "Caddyfile")):
        path = s.conf_dir / name / template
        path.parent.mkdir(parents=True, exist_ok=True)
        data = render(template)
        if template == "scrape.yml":
            config = yaml.safe_load(data)
            config["global"]["scrape_interval"] = "5s"
            config["scrape_configs"] = [
                job for job in config["scrape_configs"] if job["job_name"] in ("mariadb", "vmagent")
            ]
            data = yaml.safe_dump(config)
        path.write_text(data)
    certs = s.conf_dir / "waf/certs"
    certs.mkdir(parents=True, mode=0o700)
    runner.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(certs / "privkey.pem"),
            "-out",
            str(certs / "fullchain.pem"),
        ],
        check=True,
        quiet=True,
    )
    return defaults["carlos_log_view_user"] + ":" + password


def check(runner, credential):
    s = runner.settings

    def curl(url, login=False, status=False):
        cmd = ["exec", "-i", s.app_pod + "-carlos", "curl", "-ksS", "--max-time", "10"]
        if status:
            cmd.extend(["-o", "/dev/null", "-w", "%{http_code}"])
        else:
            cmd.append("-f")
        cmd.extend(["--config", "-", url])
        return runner.podman_user(
            cmd,
            input_text=f'user = "{credential}"\n' if login else "",
            capture=True,
            check=True,
        ).stdout

    if curl("https://localhost:18080/carlos/", status=True) != "200":
        raise CtlError("WAF did not serve CARLOS via TLS")
    print("HTTPS through WAF to Tomcat passed", flush=True)
    url = "https://localhost:9443/api/v1/query?query=mysql_up"
    if curl(url, status=True) != "401":
        raise CtlError("the monitoring endpoint did not challenge an anonymous request")
    metrics = curl("http://127.0.0.1:9104/metrics")
    replica = 'mysql_exporter_collector_success{collector="collect.slave_status"} 1'
    if "mysql_up 1" not in metrics or replica not in metrics:
        raise CtlError("MariaDB exporter scrape failed")
    for _ in range(15):
        data = json.loads(curl(url, login=True))
        if any(v["value"][1] == "1" for v in data["data"]["result"]):
            print(
                "Authenticated MariaDB metrics through vmagent, VictoriaMetrics and Caddy passed",
                flush=True,
            )
            return
        time.sleep(2)
    raise CtlError("MariaDB metrics did not reach VictoriaMetrics")
