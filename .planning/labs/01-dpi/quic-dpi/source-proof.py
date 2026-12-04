"""Bind the source package descriptor to the signed Noble release index."""
import hashlib
import json
import lzma
from pathlib import Path

root = Path("/mnt/dpi-stage")
release = (root / "release").read_text()
section = release.split("\nSHA256:\n", 1)[1]
hashes = {}
for line in section.splitlines():
    if not line.startswith(" "):
        break
    sha, size, name = line.split()
    hashes[name] = sha
index = (root / "sources.xz").read_bytes()
assert hashlib.sha256(index).hexdigest() == hashes["universe/source/Sources.xz"]
descriptor = (root / "ndpi.dsc").read_bytes()
dsc_hash = hashlib.sha256(descriptor).hexdigest()
found = []
with lzma.open(root / "sources.xz", "rt") as source:
    paragraph = []
    for line in source:
        if line.strip():
            paragraph.append(line)
            continue
        if paragraph and paragraph[0] == "Package: ndpi\n":
            text = "".join(paragraph)
            if "\nVersion: 4.2-2.1build1\n" in text:
                found.append(text)
        paragraph.clear()
assert len(found) == 1
manifest = {}
for section_line in found[0].split("Checksums-Sha256:\n", 1)[1].splitlines():
    if not section_line.startswith(" "):
        break
    digest, _, name = section_line.split()
    manifest[name] = digest
assert manifest["ndpi_4.2-2.1build1.dsc"] == dsc_hash
Path("/tmp/ndpi-source-proof.json").write_text(json.dumps({
    "package": "ndpi", "version": "4.2-2.1build1",
    "release_sha256": hashlib.sha256((root / "release").read_bytes()).hexdigest(),
    "sources_index_sha256": hashes["universe/source/Sources.xz"], "files": manifest,
}))
