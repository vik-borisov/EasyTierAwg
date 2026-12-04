#!/usr/bin/env python3
"""Extend the original clean COST trial with post-measurement buffer and admission evidence."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tomllib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

# The historical runner copies its fixed entry points into the guest working directory.
sys.path.insert(0, "/run/lab-seed")
import cost_guest

fixture = cost_guest.fixture
SWITCH = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"
ECH = ("EASYTIER_LAB_WSS_ECH_CONFIG", "EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY")
MARKER = "wss_server_write_buffer="


def text_hash(s):
    return hashlib.sha256(s.encode("ascii")).hexdigest()


def evidence(proc, role, log):
    root = Path("/proc") / str(proc.pid)
    argv = (root / "cmdline").read_bytes().split(b"\0")
    cfg = Path(os.fsdecode(argv[argv.index(b"--config-file") + 1]))
    with cfg.open("rb") as stream:
        config = tomllib.load(stream)
    env = dict(item.split(b"=", 1) for item in (root / "environ").read_bytes().split(b"\0") if item)
    ech = env.get(os.fsencode(ECH[0 if role == "client" else 1]))
    tls = config["transport_tls"]
    if role == "client":
        pin = config["peer"][0]["peer_public_key"]
    else:
        key = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(config["secure_mode"]["local_private_key"]))
        pin = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                            serialization.PublicFormat.Raw)).decode("ascii")
    markers = []
    with log.open(errors="replace") as stream:
        for line in stream:
            if MARKER in line:
                markers.append(line[line.index(MARKER):].strip())
    return {"pid": proc.pid, "core_sha256": fixture.lab.sha256(root / "exe"),
            "write_buffer_env": os.fsdecode(env[os.fsencode(SWITCH)]) if os.fsencode(SWITCH) in env else None,
            "write_buffer_markers": markers, "ca_sha256": fixture.lab.sha256(Path(tls["ca_certificate"]))
            if role == "client" else None, "leaf_sha256": fixture.lab.sha256(Path(tls["certificate"]))
            if role == "server" else None, "ech_config_sha256": fixture.lab.sha256(Path(os.fsdecode(ech))) if ech else None,
            "peer_pin_sha256": text_hash(pin), "network_secret_sha256": text_hash(config["network_identity"]["network_secret"]),
            "secure_mode": config["secure_mode"]["enabled"], "enable_encryption": config["flags"]["enable_encryption"],
            "env_names": sorted(k for k in ECH if os.fsencode(k) in env)}


def main():
    if "--wss-probe" in sys.argv:
        return fixture.main()
    trial, launch, preflight = fixture.run_trial, fixture.wss.launch, fixture.preflight
    active, pairs = {}, {}
    noise_key, node = fixture.wss.noise_key, fixture.start_node

    def measured(opts, root, selection, certificates, binaries, bodies, expected):
        state = {}
        # A separate worker runs each workload. Both arms of this trial share its identity.
        pair = pairs.setdefault(selection[1], {})
        active.update(build=selection[2], records=state, pair=pair)
        try:
            row = trial(opts, root, selection, certificates, binaries, bodies, expected)
        finally:
            active.clear()
        return {**row, "buffered_cost": state}

    def paired_noise(directory):
        if not active:
            return noise_key(directory)
        pair = active["pair"]
        if "noise" not in pair:
            pair["noise"] = noise_key(directory)
            pair["secret"] = secrets.token_hex(16)
        return pair["noise"]

    def paired_node(stack, names, directory, side, binary, certs, noise, secret):
        return node(stack, names, directory, side, binary, certs, noise,
                    active["pair"]["secret"] if active else secret)

    def scoped(stack, namespace, log, *argv):
        role = {"peer-0.log": "client", "peer-1.log": "server"}.get(log.name)
        if not role or not active:
            return launch(stack, namespace, log, *argv)
        setting = [SWITCH + "=16384"] if role == "server" and active["build"] == "candidate" else ["-u", SWITCH]
        proc = launch(stack, namespace, log, "env", *setting, *argv)
        records = active["records"]
        def capture():
            # The original trial has completed its transfer before ExitStack runs callbacks.
            records[role] = evidence(proc, role, log)
        stack.callback(capture)
        return proc

    def vm(root, certificates, binaries):
        fields = {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "vcpus": os.cpu_count(), "initial_interfaces": sorted(p.name for p in Path("/sys/class/net").iterdir()),
                  "tmpdir": os.environ["TMPDIR"]}
        with (root / "vm.json").open("x") as stream:
            print(json.dumps(fields, sort_keys=True), file=stream)
        return preflight(root, certificates, binaries)

    fixture.run_trial, fixture.wss.launch, fixture.preflight = measured, scoped, vm
    fixture.wss.noise_key, fixture.start_node = paired_noise, paired_node
    return cost_guest.main()


if __name__ == "__main__":
    main()
