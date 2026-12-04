#!/usr/bin/env python3
"""Observe two native QUIC peers on an isolated veth pair."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
from unittest.mock import patch

import pilot_guest as pilot

ROLES = ("client", "server")
PIN_FAILURE = re.compile(r"(?:pinned remote static pubkey mismatch|peer static pubkey mismatch)", re.I)


def hashed(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def peer_config(path, index, authentication, keys, wrong):
    if authentication == "network-secret":
        return path
    content = path.read_text()
    if index == 0:
        # The stock client config ends in its sole [[peer]] table.
        pin = wrong[1] if authentication == "wrong-pin" else keys[1]
        content += f'peer_public_key = "{pin}"\n'
    content += "\n[secure_mode]\nenabled = true\n"
    if index == 1:
        content += f'local_private_key = "{keys[0]}"\n'
    path.write_text(content)
    return path


def measure(slot, materials, staged):
    row = dict(slot)
    row.update(client_ip=pilot.lab.OUTER[0], server_ip=pilot.lab.OUTER[1], server_port=443, l4="UDP")
    root = pilot.OUT / "trials" / row["id"]
    root.mkdir(parents=True)
    keys, wrong, secret = materials
    auth = row["authentication"]
    binary = pilot.HERE / ("candidate-core" if row["variant"] == "v2" else "core")
    original_config = pilot.lab.node_config
    original_launch = pilot.wss.launch
    peers = {}

    def config(directory, index, transport, password):
        path = original_config(directory, index, transport, password)
        return peer_config(path, index, auth, keys, wrong)

    with pilot.lab.isolated_link(False) as names, tempfile.TemporaryDirectory() as workdir:
        work = Path(workdir)
        def launch(stack, ns, log, *args):
            if args[0] != pilot.CORE:
                return original_launch(stack, ns, log, *args)
            side = names.index(ns)
            role = ROLES[side]
            # The connector prints failed admission at debug level. Use the same
            # level on both explicit pin controls; only the matched diagnostic is exported.
            log_level = "info" if auth == "network-secret" else "debug"
            process = original_launch(stack, ns, log, str(binary), *args[1:], "--console-log-level", log_level)
            def record():
                import tomllib  # Provided by the pinned Ubuntu guest's Python.
                proc = Path("/proc") / str(process.pid)
                argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
                config_file = Path(argv[argv.index("--config-file") + 1])
                with config_file.open("rb") as stream:
                    cfg = tomllib.load(stream)
                sec = cfg.get("secure_mode", {})
                pin = cfg.get("peer", [{}])[0].get("peer_public_key") if side == 0 else None
                if side == 1 and sec.get("local_private_key"):
                    if sec["local_private_key"] != keys[0]:
                        raise ValueError("running listener used another private key")
                    pin = keys[1]
                observed = {"pid": process.pid, "exe": os.readlink(proc / "exe"), "binary": binary.name,
                            "samefile": (proc / "exe").samefile(binary), "sha256": staged[binary.name],
                            "netns_inode": (proc / "ns/net").stat().st_ino,
                            "assigned_namespace": (Path("/var/run/netns") / ns).stat().st_ino,
                            "secret_sha256": hashed(cfg["network_identity"]["network_secret"]),
                            "peer_pin_sha256": hashed(pin) if pin else None, "secure": sec.get("enabled", False),
                            "listeners": cfg["listeners"], "peers": [p["uri"] for p in cfg.get("peer", [])],
                            "flags": cfg["flags"]}
                peers[role] = observed
                sockets = pilot.CMD("ss", "-Huanp", ns=ns)
                (root / f"sockets-{role}.txt").write_text(sockets.stdout)
                # Strictly select the native admission diagnostic. Full core logs may contain credentials.
                errors = [m[0] for line in log.read_text(errors="replace").splitlines() if (m := PIN_FAILURE.search(line))]
                (root / f"pin-{role}.log").write_text("".join(e + "\n" for e in errors))
            stack.callback(record)
            return process

        for ns in names:
            if shutil.which("ethtool"):
                pilot.CMD("ethtool", "-K", pilot.lab.UPLINK, "gro", "off", "gso", "off", "tso", "off", ns=ns)
                pilot.CMD("ethtool", "-K", pilot.lab.UPLINK, "tx-udp-segmentation", "off", ns=ns)
        with patch.object(pilot.lab, "node_config", config), patch.object(pilot.wss, "launch", launch):
            with pilot.lab.capture(names, root / "wire", snaplen=0, expression=("udp", "port", "443")):
                row["start"] = pilot.clock()
                row["application"] = pilot.overlay(names, work, root, None, keys, secret, row)
                row["end"] = pilot.clock()
        for side, label in (("a", "left"), ("b", "right")):
            for suffix in ("pcap", "tcpdump.log"):
                (root / f"wire-{side}.{suffix}").rename(root / f"{label}.{suffix}")
    pilot.write_json(root / "endpoint.json", row["application"])
    pilot.write_json(root / "processes.json", peers)
    pilot.write_json(root / "row.json", row)


def main():
    if os.geteuid() != 0 or sorted(p.name for p in Path("/sys/class/net").iterdir()) != ["lo"]:
        raise ValueError("requires root in the registered offline guest")
    os.umask(0o077)
    pilot.lab.OUTER = ("192.0.2.1", "192.0.2.2")
    inputs = json.loads((pilot.HERE / "inputs.json").read_text())
    slots = json.loads((pilot.HERE / "schedule.json").read_text())
    for name, value in inputs["staged_sha256"].items():
        if Path(name).name != name or pilot.digest(pilot.HERE / name) != value:
            raise ValueError(f"{name}: staged SHA-256 mismatch")
    for name in ("inputs.json", "schedule.json"):
        shutil.copyfile(pilot.HERE / name, pilot.OUT / name)
    with tempfile.TemporaryDirectory() as workdir:
        work = Path(workdir)
        (work / "wrong").mkdir()
        material = pilot.wss.noise_key(work), pilot.wss.noise_key(work / "wrong"), secrets.token_hex(16)
        for slot in slots:
            print("native QUIC", slot["id"], flush=True)
            measure(slot, material, inputs["staged_sha256"])
    checksums = {str(p.relative_to(pilot.OUT)): pilot.digest(p) for p in sorted(pilot.OUT.rglob("*")) if p.is_file()}
    pilot.write_json(pilot.OUT / "manifest.json", {"inputs": inputs, "schedule": slots, "sha256": checksums})


if __name__ == "__main__":
    main()
