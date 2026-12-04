#!/usr/bin/env python3
"""CMake passes the four-part Rust target to Clang. Zig accepts a three-part target."""

import os
from pathlib import Path
import sys

tool = {"zig-cc": "cc", "zig-cxx": "c++"}[Path(sys.argv[0]).name]
zig = os.environ["WSS_LAB_ZIG"]
args = [arg.replace("aarch64-unknown-linux-musl", "aarch64-linux-musl")
        if arg in {"aarch64-unknown-linux-musl", "--target=aarch64-unknown-linux-musl"} else arg
        for arg in sys.argv[1:]]
os.execv(zig, [zig, tool, "-target", "aarch64-linux-musl", *args])
