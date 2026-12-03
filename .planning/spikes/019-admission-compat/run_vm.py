#!/usr/bin/env python3
"""Use the GSD 012 offline VM launcher with two builds from GSD 019's base."""

import importlib.util
from pathlib import Path


HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "012-wss-version-compat"
REVISION = "f3aae41ab55964847e90047597aa58452755aed6"


def main() -> None:
    spec = importlib.util.spec_from_file_location("dpi012_vm", PRIOR / "run_vm.py")
    experiment = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(experiment)
    experiment.ROLES = {"main": (REVISION, "old"), "privacy": (REVISION, "new")}
    experiment.SCRIPTS.update({
        "run_lab.py": HERE / "run_guest.py",
        "dpi012_lab.py": PRIOR / "run_lab.py",
    })
    raise SystemExit(experiment.main())


if __name__ == "__main__":
    main()
