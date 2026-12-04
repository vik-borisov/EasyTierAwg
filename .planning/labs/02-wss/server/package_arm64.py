"""Package BoringSSL's CMake object lists with Zig's target-aware archiver."""

import argparse
from pathlib import Path
import shlex
import shutil
import subprocess


def package(out, destination, zig):
    build = out / "build"
    lib = destination / "lib"
    lib.mkdir(parents=True, exist_ok=False)
    for name in ("crypto", "ssl"):
        manifest = build / "CMakeFiles" / f"{name}.dir" / "link.txt"
        line = manifest.read_text().splitlines()[0]
        ar, mode, archive, *objects = shlex.split(line)
        if Path(ar).name not in {"ar", "zig-ar"} or mode != "qc" or archive != f"lib{name}.a":
            raise ValueError(f"unrecognized CMake archive recipe in {manifest}")
        if not objects or any(not obj.endswith(".o") for obj in objects):
            raise ValueError(f"invalid CMake object input in {manifest}")
        for obj in objects:
            with (build / obj).open("rb") as obj_file:
                header = obj_file.read(20)
            if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != 183:
                raise ValueError(f"not an ARM64 little-endian ELF object: {obj}")
        path = (lib / archive).resolve()
        subprocess.run([zig, "ar", "rcsD", path, *objects], check=True, cwd=build)
        members = subprocess.check_output([zig, "ar", "t", path], text=True).splitlines()
        if len(members) != len(objects):
            raise ValueError(f"{archive}: {len(members)} archived, expected {len(objects)}")
        print(f"{archive}: {len(members)} ARM64 objects")
    shutil.copytree(out / "boringssl" / "include", destination / "include")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="boring-sys ARM64 Cargo OUT_DIR")
    parser.add_argument("destination", type=Path, help="fresh prebuilt directory")
    parser.add_argument("zig", type=Path, help="absolute path to the baseline Zig compiler")
    args = parser.parse_args()
    package(args.out, args.destination, args.zig.resolve())
