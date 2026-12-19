# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Select the release images while preserving the role's resource and security policy."""

from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, Mapping

import yaml

from .config import Settings
from .util import CtlError, atomic_write

Pod = Dict[str, Any]


def read(s: Settings) -> Pod:
    base = s.rendered_yaml.with_suffix(".base.yaml")
    pod: Pod = yaml.safe_load((base if base.exists() else s.rendered_yaml).read_text())
    if pod["metadata"]["name"] != s.app_pod or pod["kind"] != "Pod":
        raise CtlError("unexpected application pod identity")
    return pod


def database_only(original: Pod) -> Pod:
    pod = deepcopy(original)
    spec = pod["spec"]
    mounts: set[str] = set()
    for group, name in (("initContainers", "db-init"), ("containers", "db")):
        keep = [entry for entry in spec[group] if entry["name"] == name]
        if len(keep) != 1 or keep[0].get("ports"):
            raise CtlError(f"expected one private {name} container")
        spec[group] = keep
        mounts.update(m["name"] for m in keep[0]["volumeMounts"])
    spec["volumes"] = [v for v in spec["volumes"] if v["name"] in mounts]
    if spec.get("hostNetwork"):
        raise CtlError("maintenance requires private networking")
    return pod


def managed(original: Pod, images: Mapping[str, str], prefix_dir: Path, runtime: Path) -> Pod:
    pod = deepcopy(original)
    spec = pod["spec"]
    containers = {c["name"]: c for c in spec["containers"] + spec["initContainers"]}
    if "renderer" in containers:
        raise CtlError("expected a clean base spec. Re-run the provisioning playbook")
    for name in ("carlos", "carlos-init", "tls-init", "drugref", "drugref-init"):
        group = "drugref" if name.startswith("drugref") else "carlos"
        containers[name].update(image=images[group], imagePullPolicy="Never")
    for name in ("carlos", "drugref"):
        env = containers[name]["env"]
        opts = next(item for item in env if item["name"] == "CATALINA_OPTS")
        if name == "drugref":
            opts["value"] = " ".join(
                x for x in opts["value"].split() if not x.startswith("-Dhibernate.")
            )
        else:
            opts["value"] += (
                " -javaagent:/opt/carlos-configuration-preflight.jar="
                "/run/carlos-config/carlos.properties"
            )
            env.append({"name": "EFORM_RENDER_SANDBOX", "value": "true"})
    # Managed instances always provision accounts before starting Tomcat.
    # Check the assembled file (including any sealed fragment) on reboot too.
    for name, path, key in (
        ("carlos", "/run/carlos-config/carlos.properties", "db_username"),
        ("drugref", "/run/drugref-config/drugref2.properties", "db_user"),
    ):
        containers[name + "-init"]["command"][-1] += (
            f"""; [ "$(grep '^{key}=' {path} | sort -u)" = '{key}={name}' ] || """
            f"""{{ echo 'Expected the managed {name} database account' >&2; exit 1; }}"""
        )
    init = containers["carlos-init"]
    init["command"][-1] += (
        "; cd /opt/documents; find carlos -type d | while read -r path; do "
        'dest=/var/lib/CarlosDocument/$path; if [ ! -d "$dest" ]; then '
        'mkdir -m 2750 "$dest"; chown 10001:10001 "$dest"; fi; done'
        "; chown 10013:10013 /scratch"
    )
    scratch = {"name": "renderer-scratch", "mountPath": "/scratch"}
    init["volumeMounts"].append(scratch.copy())
    spec["volumes"].extend(
        [
            {"name": "renderer-prefix", "hostPath": {"path": str(prefix_dir), "type": "Directory"}},
            # Podman 4.9 ignores emptyDir.medium. Use the same per-instance
            # /run tmpfs handoff as the app's init container.
            {
                "name": "renderer-scratch",
                "hostPath": {
                    "path": str(runtime / "runtime" / "renderer-scratch"),
                    "type": "DirectoryOrCreate",
                },
            },
        ]
    )
    spec["containers"].append(
        {
            "name": "renderer",
            "image": images["renderer"],
            "imagePullPolicy": "Never",
            "securityContext": {
                "runAsUser": 10013,
                "runAsGroup": 10013,
                "runAsNonRoot": True,
                "readOnlyRootFilesystem": True,
                "allowPrivilegeEscalation": False,
                # Chromium needs chroot inside its own unprivileged user namespace.
                "capabilities": {"drop": ["ALL"], "add": ["SYS_CHROOT"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "volumeMounts": [
                scratch,
                {"name": "renderer-prefix", "mountPath": "/run/renderer", "readOnly": True},
            ],
            "resources": {"limits": {"memory": "1536Mi", "cpu": "2"}},
            "livenessProbe": {
                "exec": {
                    "command": [
                        "sh",
                        "-ec",
                        'curl -fsS -m5 "http://127.0.0.1:9515/'
                        '$(cat /run/renderer/prefix)/status" >/dev/null',
                    ]
                },
                "initialDelaySeconds": 20,
                "periodSeconds": 30,
                "timeoutSeconds": 8,
            },
        }
    )
    return pod


def render(s: Settings, images: Mapping[str, str]) -> None:
    base = s.rendered_yaml.with_suffix(".base.yaml")
    if not base.exists():
        atomic_write(base, s.rendered_yaml.read_text(), 0o644)
    pod = managed(read(s), images, s.conf_dir / "renderer", s.run_secrets_dir)
    atomic_write(s.rendered_yaml, yaml.safe_dump(pod, sort_keys=False), 0o644)
