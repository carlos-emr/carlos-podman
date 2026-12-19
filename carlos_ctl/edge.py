# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Pod-specific operations for the two TLS consumers and the WAF."""

import ipaddress
from pathlib import Path
from typing import Dict, List

import yaml

from .runner import Runner
from .util import CtlError, atomic_write, log, warn

CLINICAL = {
    "REQUEST-900-CARLOS-CLINICAL.conf": [
        "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf",
        "REQUEST-901-FORM-PROSE-EXCLUSIONS-BEFORE-CRS.conf",
    ],
    "RESPONSE-999-CARLOS-CLINICAL.conf": ["RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"],
}


def install_policy(runner: Runner, images: Dict[str, str]) -> None:
    """Keep generated clinical rules coupled to the release that shipped the forms."""
    s = runner.settings
    folder = s.conf_dir / "waf"
    spec = s.rendered_waf_yaml.read_text()
    for target, sources in CLINICAL.items():
        if target not in spec:
            raise CtlError("re-run the role to stage release WAF mounts")
        rules = runner.podman_user(
            [
                "run",
                "--rm",
                "--network",
                "none",
                "--pull=never",
                "--entrypoint",
                "/bin/cat",
                images["provisioner"],
                *["/opt/clinical/" + f for f in sources],
            ],
            capture=True,
            check=True,
        ).stdout
        if not rules.strip():
            raise CtlError("empty clinical rules")
        # The Podman cookie policy is also present in the native after-CRS file.
        if target.startswith("RESPONSE"):
            rules = (
                "\n".join(
                    line
                    for line in rules.splitlines()
                    if "!REQUEST_COOKIES:/^JSESSIONID$/" not in line
                )
                + "\n"
            )
        atomic_write(folder / target, rules, 0o644)


def restart_waf(runner: Runner) -> None:
    from . import lifecycle2

    s = runner.settings
    if runner.systemd_running() and (s.quadlet_dir() / f"{s.waf_pod}.kube").exists():
        runner.systemctl_user(["restart", f"{s.waf_pod}.service"], check=True)
    else:
        runner.podman_user(
            [
                "kube",
                "play",
                "--replace",
                "--network",
                s.edge_net_name,
                "--log-driver",
                "journald",
                str(s.rendered_waf_yaml),
            ],
            check=True,
        )
    if not lifecycle2.wait_app_ready(runner) or not lifecycle2.waf_no_root_gate(runner):
        raise CtlError("front door failed health or ownership check")


def waf(runner: Runner, args: List[str]) -> int:
    s = runner.settings
    container = f"{s.waf_pod}-waf"
    if args[:1] == ["tail"]:
        count = args[1] if len(args) == 2 else "50"
        if len(args) > 2 or not count.isdigit() or not 1 <= int(count) <= 5000:
            raise CtlError("usage: waf tail [1-5000]")
        return int(runner.podman_user(["logs", "--tail", count, container]).returncode)
    if args in ([], ["status"]):
        print("Policy directory", s.conf_dir / "waf")
        return int(
            runner.podman_user(["exec", container, "printenv", "MODSEC_RULE_ENGINE"]).returncode
        )
    if args == ["reload"]:
        restart_waf(runner)
        return 0
    if args not in (["blocking"], ["detect-only"]):
        raise CtlError("usage: waf status|tail [lines]|reload|detect-only|blocking")
    original = s.rendered_waf_yaml.read_text()
    data = yaml.safe_load(original)
    waf_container = next(c for c in data["spec"]["containers"] if c["name"] == "waf")
    engine = next(e for e in waf_container["env"] if e["name"] == "MODSEC_RULE_ENGINE")
    if args == ["detect-only"]:
        warn("Triage only. WAF blocking will be disabled until 'waf blocking' or a role rerun")
    engine["value"] = "On" if args == ["blocking"] else "DetectionOnly"
    atomic_write(s.rendered_waf_yaml, yaml.safe_dump(data, sort_keys=False), 0o644)
    try:
        restart_waf(runner)
    except Exception:
        atomic_write(s.rendered_waf_yaml, original, 0o644)
        restart_waf(runner)
        raise
    return 0


def check_pair(runner: Runner, cert: Path, key: Path) -> None:
    """Compare public keys, and require a current certificate for this server."""
    server = runner.settings.get("SERVER_NAME")
    try:
        ipaddress.ip_address(server)
        verification = "-verify_ip"
    except ValueError:
        verification = "-verify_hostname"
    runner.run(["openssl", "x509", "-noout", "-checkend", "0", "-in", str(cert)], check=True)
    runner.run(
        [
            "openssl",
            "verify",
            "-partial_chain",
            "-trusted",
            str(cert),
            verification,
            server,
            str(cert),
        ],
        check=True,
    )
    public = runner.run(
        ["openssl", "x509", "-pubkey", "-noout", "-in", str(cert)], capture=True, check=True
    ).stdout
    key_public = runner.run(
        ["openssl", "pkey", "-pubout", "-in", str(key), "-passin", "pass:"],
        capture=True,
        check=True,
    ).stdout
    if not public or public != key_public:
        raise CtlError("certificate and private key do not match")


def cert(runner: Runner, args: List[str]) -> int:
    from . import tlsops

    s = runner.settings
    mode = s.get("CARLOS_TLS_MODE") or "selfsigned"
    folder = s.conf_dir / "waf" / "certs"
    chain = folder / "fullchain.pem"
    if args in ([], ["status"]):
        log(f"Configured TLS mode {mode}")
        return int(
            runner.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(chain),
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-fingerprint",
                    "-sha256",
                ]
            ).returncode
        )
    if args != [mode]:
        raise CtlError("select selfsigned, manual or acme in carlos_tls_mode and rerun the role")
    if mode == "acme":
        return tlsops.cmd_cert_renew(runner)
    if mode == "selfsigned":
        tlsops.ensure_selfsigned_cert(runner)
    elif mode != "manual":
        raise CtlError("unknown TLS mode")
    check_pair(runner, chain, folder / "privkey.pem")
    if tlsops._restart_cert_consumers(runner):
        raise CtlError("certificate ready but consumer restart failed")
    return 0
