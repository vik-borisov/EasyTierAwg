"""Compatibility and admission over an open, private veth pair. No classifier."""
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from unittest.mock import patch

import wss_guest as native

p = native.pilot
assert sorted(x.name for x in Path("/sys/class/net").iterdir()) == ["lo"]
os.umask(0o077)
p.lab.OUTER = ("198.51.100.1", "198.51.100.2")
p.wss.HOST = p.HOST
staged = {key: p.digest(p.HERE / key) for key in ["candidate-core", "cli", "core"]}
inputs = json.loads((p.OUT / "inputs.json").read_text())
if any(p.digest(p.HERE / name) != checksum for name, checksum in inputs["staged_sha256"].items()):
    raise ValueError("VM inputs do not match host checksums")
results = []


def diagnostic_launch(original):
    def launch(stack, namespace, log, *args):
        if args[-2:] == ("--console-log-level", "info"):
            args = (*args[:-1], "debug")
        return original(stack, namespace, log, *args)
    return launch


def save_errors(source, destination):
    selected = []
    for line in source.read_text(errors="replace").splitlines():
        line = native.ANSI.sub("", line)
        if not re.search(r"manual connect.{0,30}(?:fail|error)|peer endpoint unavailable|handshake|certificate|alert|mismatch|rejected",
                         line, re.I):
            continue
        if re.search(r"private.?key|network.?secret|-----BEGIN|TomlConfig|ConfigFile", line, re.I):
            continue
        if not re.search(r"fail|error|alert|mismatch|reject|invalid|unknown", line, re.I):
            continue
        # Startup/configuration logs may contain credentials. Retain only failure diagnostics
        # and mask long tokens there as well, including base64 Noise keys and hex secrets.
        line = re.sub(r"[A-Za-z0-9_+/=-]{27,}", "[redacted]", line)
        selected.append(line[:800])
    destination.write_text("\n".join(selected[:40]) + "\n")


with tempfile.TemporaryDirectory() as root:
    directory = Path(root)
    keys, material = native.public_material(directory, p.certs, {"wrong-ca", "wrong-peer"})
    noise = p.wss.noise_key(directory)
    secret = secrets.token_hex(16)
    for variant, negative in [("baseline", None), ("candidate", None), ("candidate", "wrong-ca"),
                              ("candidate", "stale"), ("candidate", "wrong-peer")]:
        name = f"interop-{variant}-{negative or 'valid'}"
        row = dict(id=name, pair=name, protocol="wss", case="overlay", arm="off", variant=variant)
        if negative:
            row["negative"] = negative
        folder = p.OUT / name
        folder.mkdir()
        with p.wss.topology("open") as names, tempfile.TemporaryDirectory() as work:
            for role, namespace in zip(("client", "server"), names, strict=True):
                rules = p.CMD("iptables-save", ns=namespace).stdout
                if any(line.startswith("-A ") for line in rules.splitlines()):
                    raise ValueError("open interop link contains packet-filter rules")
                (folder / f"iptables-{role}.txt").write_text(rules)
            with patch.object(p.wss, "launch", diagnostic_launch(p.wss.launch)):
                result = native.measured_overlay(p.overlay, material, staged, names, Path(work), folder, keys, noise, secret, row)
            for index, role in enumerate(("client", "server")):
                save_errors(Path(work) / f"peer-{index}.log", folder / f"errors-{role}.txt")
            p.write_json(folder / "delivery.json", result)
            results.append(dict(id=name, stage=result["stage"], delivered=result["delivered"]))
p.write_json(p.OUT / "compatibility.json", dict(staged_sha256=staged, path="open-veth", results=results))
print(json.dumps(results), flush=True)
