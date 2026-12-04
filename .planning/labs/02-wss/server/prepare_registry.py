"""Extend a private copy of the f3aae41a Cargo local registry with pinned ECH dependencies."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


CRATES = {
    "boring": ("5.6.1", "093fe0c9f8d2f593cca339fe6cc5a86121bfad806c6430c0d07293f46af00141"),
    "boring-sys": ("5.6.1", "c3be6e18ffdb4eb2bed4ecafb8cea7bdce3eae02350814035ba62c560ddb959f"),
    "tokio-boring": ("5.6.1", "790ec3d868b9d31b41d8f1cfa51f852d6c083ddd9a6345e1fb08ebcb95a2dbb7"),
    "antidote": ("1.1.0", "307f1158c6f649671b2c5b2939b7513de520500dfe92913a49d5d313e44a6ee7"),
    "fslock": ("0.2.1", "04412b8935272e3a9bae6f48c7bfff74c2911f60525404edfdd28e49884c3bfb"),
    "linked_hash_set": ("0.1.6", "984fb35d06508d1e69fc91050cceba9c0b748f983e6739fa2c7a9237154c52c8"),
    "linked-hash-map": ("0.5.6", "0717cef1bc8b636c6e1c1bbdefc09e6322da8a9321966e8928ef80d20f7f770f"),
}


def fetch(url):
    return subprocess.check_output(["curl", "--fail", "--silent", "--show-error", "--location", url])


def prepare(registry):
    if not (registry / "index").is_dir():
        raise ValueError("supply a private copy of the baseline local registry")
    for name, (version, checksum) in CRATES.items():
        relative = f"{name[:2]}/{name[2:4]}/{name}"
        dest = registry / "index" / relative
        records = [json.loads(line) for line in fetch(f"https://index.crates.io/{relative}").splitlines()]
        record = next(item for item in records if item["vers"] == version)
        if record["cksum"] != checksum or record["yanked"]:
            raise ValueError(f"{name} {version}: unexpected index record")
        filename = f"{name}-{version}.crate"
        archive = registry / filename
        data = archive.read_bytes() if archive.exists() else fetch(f"https://static.crates.io/crates/{name}/{filename}")
        if hashlib.sha256(data).hexdigest() != checksum:
            raise ValueError(f"{filename}: archive checksum mismatch")
        archive.write_bytes(data)
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Preserve any existing versions if the same crate was used by the baseline.
        old = [json.loads(s) for s in dest.read_bytes().splitlines()] if dest.exists() else []
        dest.write_text("".join(json.dumps(x) + "\n" for x in old if x["vers"] != version)
                        + json.dumps(record) + "\n")
        print(filename, checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    prepare(parser.parse_args().registry)
