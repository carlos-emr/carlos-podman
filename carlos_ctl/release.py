# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Release artifacts and site overlays. Never install a package on the pod host."""

import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .config import Settings
from .runner import Runner
from .util import CtlError, atomic_write, log

ROOT = Path(__file__).resolve().parents[1] / "release"
TARGETS = ("carlos", "drugref", "renderer", "provisioner")
MANIFEST = ROOT / "manifest.json"
Props = Dict[str, str]


def manifest() -> Dict[str, Any]:
    with MANIFEST.open() as stream:
        meta: Dict[str, Any] = json.load(stream)
    if meta["format"] != 1 or len(meta["packages"]) != 3:
        raise CtlError("unsupported release manifest")
    return meta


def verify(path: Path, digest: str) -> None:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    if h.hexdigest() != digest:
        raise CtlError(f"release SHA-256 verification failed for {path.name}")


def stage(runner: Runner, directory: Path) -> None:
    meta = manifest()
    checksums = []
    for name, digest in meta["packages"].items():
        if not re.fullmatch(r"carlos[-a-z0-9._]+\.deb", name):
            raise CtlError("invalid package name")
        dest = directory / name
        source = os.environ.get("CARLOS_RELEASE_DIR")
        if source:
            shutil.copyfile(Path(source) / name, dest)
        else:
            url = f"https://github.com/carlos-emr/carlos/releases/download/{meta['release']}/{name}"
            runner.run(
                [
                    "curl",
                    "-q",
                    "--proto",
                    "=https",
                    "--retry",
                    "3",
                    "-fsSL",
                    "--max-time",
                    "1200",
                    "-o",
                    str(dest),
                    url,
                ],
                check=True,
            )
        verify(dest, digest)
        checksums.append(f"{digest}  {name}\n")
    (directory / "SHA256SUMS").write_text("".join(checksums))
    for file in ("Containerfile", "manifest.json", "provision.py", "render.sh"):
        shutil.copyfile(ROOT / file, directory / file)
    for file in (
        "tomcat/server.xml",
        "tomcat/context.xml",
        "drugref/server.xml",
        "drugref/drugref2-context.xml",
    ):
        src = ROOT / "conf" / file
        if not src.exists():
            src = ROOT.parent / "conf" / file
        (directory / "conf" / file).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src, directory / "conf" / file)


def image_id(runner: Runner, tag: str) -> str:
    digest = (
        runner.podman_user(
            ["image", "inspect", "--format", "{{.Id}}", tag], capture=True, check=True
        )
        .stdout.strip()
        .removeprefix("sha256:")
    )
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise CtlError(f"missing local image {tag}")
    return digest


def build(runner: Runner) -> Props:
    """Transfer only reviewed files, without trusting service-owned build paths as root."""
    if platform.machine() not in ("x86_64", "amd64"):
        raise CtlError("this release ships amd64 Chromium only")
    s = runner.settings
    user = ["runuser", "-u", s.service_user, "--"]
    nonce = secrets.token_hex(10)
    context = f"/var/tmp/carlos-{nonce}"  # noqa: S108 - random, exclusive mkdir as service user
    images = {}
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as archive:
        stage(runner, Path(tmp))
        with tarfile.open(fileobj=archive, mode="w") as tar:
            tar.add(tmp, arcname=".")
        archive.seek(0)
        runner.run(user + ["mkdir", "-m700", context], check=True)
        try:
            runner.run(user + ["tar", "-xf", "-", "-C", context], stdin=archive, check=True)
            for target in TARGETS:
                tag = f"localhost/{s.instance}-{target}:{manifest()['release']}-{nonce}"
                runner.podman_user(
                    [
                        "build",
                        "--layers",
                        "--target",
                        target,
                        "--tag",
                        tag,
                        "-f",
                        f"{context}/Containerfile",
                        context,
                    ],
                    check=True,
                )
                runner.podman_user(
                    [
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "--pull=never",
                        "--entrypoint",
                        "/bin/true",
                        tag,
                    ],
                    check=True,
                )
                images[target] = tag
                images[target + "_id"] = image_id(runner, tag)
        finally:
            runner.run(user + ["rm", "-rf", "--", context])
    return images


def check_images(runner: Runner, images: Props) -> None:
    for target in TARGETS:
        if image_id(runner, images[target]) != images[target + "_id"]:
            raise CtlError(f"{target} image differs from its recorded release")


def province(s: Settings) -> str:
    def normalize(value: str) -> str:
        choice = value.strip().lower()
        return "on" if choice in ("generic", "other") else choice

    inventory = normalize(s.get("CARLOS_PROVINCE"))
    installed = ""
    if s.properties_file.is_file():
        installed = normalize(values(s.properties_file.read_text()).get("billregion", ""))
    if installed and inventory and installed != inventory:
        raise CtlError(
            "inventory province conflicts with installed billregion. "
            "Check the clinic identity before maintenance"
        )
    if (installed or inventory) not in ("on", "bc"):
        raise CtlError("set carlos_billing_province to ON or BC in the playbook")
    return installed or inventory


# These keys are also read by literal key=value consumers (init, seal, rotation).
# Normalize the single definition before handing the file to those consumers.
_MANAGED = {
    "billregion",
    "project_home",
    "carlos.flyway.onBoot",
    "carlos.flyway.locations",
    "db_reporting_username",
    "db_reporting_password",
    "db_username",
    "db_user",
    "db_password",
    "db_driver",
    "db_url",
    "drugref_url",
    "BASE_DOCUMENT_DIR",
    "tomcat_path",
    "INVOICE_DIR",
    "FAX_INCOMING_DIR",
    "INTEGRATOR_LOGGING_ENABLED",
}


def _property(line: str) -> Tuple[str, str]:
    line = line.lstrip(" \t\f")
    if not line or line.startswith(("#", "!")):
        return "", ""
    if (len(line) - len(line.rstrip("\\"))) % 2:
        raise CtlError("review continued Java property lines before conversion")
    match = re.match(r"([^:= \t\f]+)[ \t\f]*(?:[:=][ \t\f]*)?(.*)", line)
    if not match:
        return "", ""
    if "\\" in match[1]:
        raise CtlError("review escaped Java property names before conversion")
    return match[1], match[2]


def _normalized(content: str) -> Tuple[str, Props]:
    result: Props = {}
    lines = []
    for line in content.split("\n"):
        key, value = _property(line)
        if key in _MANAGED or key.startswith("eform_pdf_browser_"):
            if key in result:
                raise CtlError(f"duplicate managed Java property {key}. Keep one definition")
            line = f"{key}={value}"
        if key:
            result[key] = value
        lines.append(line)
    return "\n".join(lines), result


def values(content: str) -> Props:
    return _normalized(content)[1]


def overlay(content: str) -> Tuple[str, List[str]]:
    """Remove only exact stock lines from the previous generated template.

    Refuse ambiguous continuations and duplicate keys in an old generated
    file. Keep explicit site, credential and clinical choices (including no).
    """
    stock = set((ROOT / "legacy.sha256").read_text().splitlines())
    lines = content.split("\n")
    candidates = [line for line in lines if hashlib.sha256(line.encode()).hexdigest() in stock]
    if len(candidates) < 50:  # a site overlay, not the old generated file
        return content, []
    remove = set(candidates)
    source_keys = [_property(line)[0] for line in lines]
    for line in candidates:
        if source_keys.count(line.partition("=")[0]) != 1:
            remove.discard(line)
    return (
        "\n".join(line for line in lines if line not in remove) + "\n",
        sorted(line.partition("=")[0] for line in remove),
    )


def changes(s: Settings, token: str) -> Props:
    prov = province(s)
    return {
        "billregion": prov.upper(),
        "project_home": "carlos",
        "carlos.flyway.onBoot": "validate",
        "carlos.flyway.locations": f"classpath:db/migration/common,classpath:db/migration/{prov}",
        "db_reporting_username": "carlos_report",
        "drugref_url": "http://127.0.0.1:8180/drugref2/DrugrefService",
        "eform_pdf_browser_chromium_path": "",
        "eform_pdf_browser_chromedriver_path": "",
        "eform_pdf_browser_service_url": f"http://127.0.0.1:9515/{token}",
        "eform_pdf_browser_base_url": "http://127.0.0.1:8080/carlos",
        "eform_pdf_browser_startup_check": "warn",
    }


def _apply_properties(content: str, updates: Props) -> str:
    """Combine all edits into one checked replacement of each site file."""
    remaining = updates.copy()
    lines = []
    for line in content.split("\n"):
        key = line.partition("=")[0]
        if key in remaining:
            line = f"{key}={remaining.pop(key)}"
        lines.append(line)
    if lines and lines[-1] == "":
        lines.pop()
    lines.extend(f"{key}={value}" for key, value in remaining.items())
    return "\n".join(lines) + "\n"


def config_diff(s: Settings, apply: bool = False) -> int:
    original = s.properties_file.read_bytes()
    content = original.decode().replace("\r\n", "\n").replace("\r", "\n")
    migrated, removed = overlay(content)
    migrated, props = _normalized(migrated)
    drugref = s.drugref_properties_file
    original_drugref = drugref.read_bytes() if drugref.is_file() else b""
    drugref_content, _ = _normalized(
        original_drugref.decode().replace("\r\n", "\n").replace("\r", "\n")
    )
    token = props.get("eform_pdf_browser_service_url", "").split("/")[-1]
    if not re.fullmatch("[0-9a-f]{64}", token):
        token = secrets.token_hex(32)
    updates = changes(s, token)
    if not props.get("INTEGRATOR_LOGGING_ENABLED"):
        updates["INTEGRATOR_LOGGING_ENABLED"] = "false"
    # Match the old role's literal defaults only. Leave site paths untouched.
    if props.get("tomcat_path") == "/var/lib/tomcat/":
        updates["tomcat_path"] = "/usr/local/tomcat/"
    if props.get("BASE_DOCUMENT_DIR") == "/var/lib/CarlosDocument":
        updates["BASE_DOCUMENT_DIR"] = "/var/lib/CarlosDocument/"
    for key, value in (("INVOICE_DIR", "billing/invoices"), ("FAX_INCOMING_DIR", "fax-incoming")):
        if not props.get(key):
            updates[key] = "/var/lib/CarlosDocument/carlos/" + value
    if not props.get("db_reporting_password"):
        updates["db_reporting_password"] = secrets.token_hex(32)
    for key in removed:
        print("inherit", key)
    for key, value in updates.items():
        if props.get(key) != value:
            print("manage", key)
    print("manage DrugRef db_driver, db_url")
    if not apply:
        return 0
    if not drugref.is_file():
        raise CtlError("missing DrugRef properties. Re-run the role")
    drugref_updates = {
        "db_driver": "org.mariadb.jdbc.Driver",
        "db_url": "jdbc:mariadb://127.0.0.1:3306/drugref2",
    }
    replacements = (
        (s.properties_file, original, _apply_properties(migrated, updates)),
        (drugref, original_drugref, _apply_properties(drugref_content, drugref_updates)),
    )
    # Detect an already changed pair before writing either member. The
    # atomic writer checks each file again after preparing its replacement.
    for path, old, _new in replacements:
        if path.read_bytes() != old:
            raise CtlError(f"{path.name} changed during conversion. Review config diff and retry")
    for path, old, new in replacements:
        if old != new.encode():
            atomic_write(path, new, owner=path.stat(), expected=old)
    # Only this token enters the renderer. It has no database or document mounts.
    prefix = s.conf_dir / "renderer" / "prefix"
    if prefix.parent.is_symlink():
        raise CtlError("refusing a symlinked renderer directory")
    if not prefix.parent.exists():
        prefix.parent.mkdir(mode=0o755)
        prefix.parent.chmod(0o755)
    atomic_write(prefix, token + "\n", mode=0o444)
    log("Configured release overlay")
    return 0
