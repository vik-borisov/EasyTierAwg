#!/usr/bin/env python3
"""Use the GSD 013 fixtures with the two committed builds selected for GSD 014."""

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "013-wss-address-recovery"))
import run_vm

BASE = "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4"
MERGE = "f3aae41ab55964847e90047597aa58452755aed6"
MANIFESTS = {
    "main": HERE.parent / "012-wss-version-compat/evidence/main-build.json",
    "candidate": HERE / "evidence/merged-build.json",
}


def check_build(role, observed):
    pinned = json.loads(MANIFESTS[role].read_text())
    if observed != pinned or observed["source"] != {"main": BASE, "candidate": MERGE}[role]:
        raise ValueError(f"{role}: unexpected provenance or revision")
    if observed["target"] != "aarch64-unknown-linux-musl" or observed.get("patch_sha256"):
        raise ValueError(f"{role}: unexpected target or source patch")


if __name__ == "__main__":
    sys.exit(run_vm.main(check_build, HERE / "admission_controls.py"))
