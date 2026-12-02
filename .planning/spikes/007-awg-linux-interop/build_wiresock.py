#!/usr/bin/env python3
"""Build the small Linux launcher against the exact EasyTier WireSock pin."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


REVISION = "ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d"
HERE = Path(__file__).resolve().parent


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="clean wiresock-boringtun checkout")
    parser.add_argument("--output", type=Path, required=True, help="new launcher file")
    parser.add_argument("--target", default="aarch64-unknown-linux-musl")
    parser.add_argument("--cargo", default="cargo")
    args = parser.parse_args()
    source = args.source.resolve()
    library = source / "boringtun"
    if not (library / "Cargo.toml").is_file() or git(source, "rev-parse", "HEAD") != REVISION:
        parser.error(f"--source must point at WireSock revision {REVISION}")
    if git(source, "status", "--porcelain", "--untracked-files=no"):
        parser.error("the pinned WireSock source has tracked changes")
    output = args.output.resolve()
    if output.exists():
        parser.error(f"output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wiresock007-", dir=output.parent) as temp:
        project = Path(temp)
        (project / "src").mkdir()
        shutil.copyfile(HERE / "wiresock_device.rs", project / "src/main.rs")
        shutil.copyfile(HERE / "wiresock_device.Cargo.lock", project / "Cargo.lock")
        (project / "Cargo.toml").write_text(f'''[package]
name = "wiresock-device"
version = "0.1.0"
edition = "2021"

[dependencies]
boringtun = {{ path = {json.dumps(str(library))}, default-features = false, features = ["device"] }}
''')
        subprocess.run([args.cargo, "build", "--offline", "--locked", "--release",
                        "--target", args.target, "--target-dir", str(project / "target")],
                       cwd=project, check=True)
        built = project / "target" / args.target / "release" / "wiresock-device"
        shutil.copy2(built, output)
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    main()
