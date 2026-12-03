#!/usr/bin/env python3
"""Stage the current-product runner through the existing offline VM launcher."""

import importlib.util
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("base_vm", ROOT / ".planning/spikes/001-dpi-baseline/run_vm.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
BUILD_SEED = BASE.build_seed


def build_seed(work, args):
    source = Path(__file__).resolve().parent
    stage = work / "current-lab"
    stage.mkdir()
    shutil.copyfile(source / "run_current.py", stage / "run_lab.py")
    shutil.copyfile(source / "run_lab.py", stage / "engine_fixture.py")
    args.lab_dir = stage
    return BUILD_SEED(work, args)


BASE.build_seed = build_seed

if __name__ == "__main__":
    raise SystemExit(BASE.main())
