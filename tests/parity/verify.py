# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Check the pinned release bytes, or capture a non-PHI reference from a clean Debian fixture."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from carlos_ctl import release
from carlos_ctl.config import Settings
from carlos_ctl.runner import Runner


def reference(province):
    expected = json.loads((HERE / "reference.json").read_text())
    subprocess.run(["carlos-ctl", "db-validate"], check=True)
    subprocess.run(["carlos-ctl", "check"], check=True)
    evidence = subprocess.check_output(
        ["mariadb", "--protocol=socket", "--user=root", "-BN"],
        input=(HERE / "evidence.sql").read_bytes(),
    )
    if hashlib.sha256(evidence).hexdigest() != expected[province]["sha256"]:
        raise SystemExit(
            "reference mismatch. Inspect the ordered evidence on the disposable fixture"
        )
    print(province, len(evidence.splitlines()), "Debian evidence rows match")


def stage(directory):
    directory.mkdir(exist_ok=True, parents=True)
    release.stage(Runner(Settings({})), directory)
    for package in release.manifest()["packages"]:
        repo = "carlos-emr/carlos-ctl" if package.startswith("carlos-ctl_") else "carlos-emr/carlos"
        command = ["gh", "attestation", "verify", str(directory / package), "--repo", repo]
        if repo.endswith("/carlos"):
            command.extend(["--signer-workflow", f"{repo}/.github/workflows/deb-packages.yml"])
        subprocess.run(command, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--debian", choices=("on", "bc"))
    group.add_argument("--stage", type=Path)
    args = parser.parse_args()
    if args.debian:
        reference(args.debian)
    else:
        stage(args.stage)
