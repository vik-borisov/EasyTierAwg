#!/usr/bin/env python3
"""Compare two native WSS builds using the Phase 1 isolated guest trial."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tomllib
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

import ech_material
import pilot_guest as pilot

ROLES = ("client", "server")
ECH_CLIENT = "EASYTIER_LAB_WSS_ECH_CONFIG"
ECH_SERVER = "EASYTIER_WSS_ECH_SERVER_CONFIG"
ECH_KEY = "EASYTIER_WSS_ECH_SERVER_KEY"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
IP_PORT = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}"
ACCEPTED = re.compile(
    rf"wss_ech=accepted role=(client|server) local_addr=({IP_PORT}) "
    rf"peer_addr=({IP_PORT}) inner_name=([a-zA-Z0-9.-]+)"
)
ERRORS = {
    "ech-rejected": r"ServerRejectedEncryptedClientHello|server rejected encrypted client hello",
    "tls-certificate": r"UnknownIssuer|BadSignature|invalid peer certificate|certificate verify failed",
    "peer-pin": r"pinned remote static pubkey mismatch|peer static pubkey mismatch",
    "tls-alert": r"received fatal alert:\s*(?:BadCertificate|UnknownCA|ECHRequired)",
    "server-handshake": r"WSS ECH server handshake",
}


def text_hash(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def public_material(directory, create_certs, negatives):
    keys = create_certs(directory)
    ca, leaf, _ = keys
    ext = directory / "leaf.ext"
    ext.write_text(ext.read_text().rstrip() + ",DNS:" + ech_material.PUBLIC_NAME + "\n")
    pilot.CMD("openssl", "x509", "-req", "-in", str(directory / "leaf.csr"), "-CA", str(ca),
              "-CAkey", str(directory / "ca.key"), "-CAserial", str(directory / "ca.srl"),
              "-out", str(leaf), "-days", "1", "-extfile", str(ext))
    for name in (pilot.HOST, ech_material.PUBLIC_NAME):
        pilot.CMD("openssl", "verify", "-CAfile", str(ca), "-verify_hostname", name, str(leaf))
    active = ech_material.create(directory / "active")
    stale = ech_material.create(directory / "stale")
    files = {"ca.pem": ca, "leaf.pem": leaf, "ech-config.bin": active / "ech-config.bin",
             "ech-config-list.bin": active / "ech-config-list.bin",
             "stale-ech-config-list.bin": stale / "ech-config-list.bin"}
    wrong_ca, wrong_pin = None, None
    if "wrong-ca" in negatives:
        other = directory / "other-ca"
        other.mkdir()
        wrong_ca = create_certs(other)[0]
        files["wrong-ca.pem"] = wrong_ca
    if "wrong-peer" in negatives:
        other = directory / "other-peer"
        other.mkdir()
        wrong_pin = pilot.wss.noise_key(other)[1]
    public = pilot.OUT / "public"
    public.mkdir()
    for name, source in files.items():
        shutil.copyfile(source, public / name)
    return keys, (active, stale, wrong_ca, wrong_pin)


def public_log(source, destination):
    events = []
    with source.open(errors="replace") as raw, destination.open("x") as out:
        for line in raw:
            line = ANSI.sub("", line)
            # Keep only endpoint statements with public data. Startup logs can contain TOML secrets.
            stamp = re.search(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?Z?", line)
            prefix = stamp[0] + " " if stamp else ""
            accepted = ACCEPTED.search(line)
            if accepted:
                role, local, peer, name = accepted.groups()
                out.write(prefix + accepted[0] + "\n")
                events.append({"kind": "accepted", "role": role, "local_addr": local,
                               "peer_addr": peer, "inner_name": name})
            for kind, pattern in ERRORS.items():
                match = re.search(pattern, line, re.I)
                if match:
                    out.write(prefix + match[0] + "\n")
                    events.append({"kind": kind, "text": match[0]})
    return events


def current_config(config, role):
    with config.open("rb") as stream:
        cfg = tomllib.load(stream)
    tls, secure = cfg["transport_tls"], cfg["secure_mode"]
    result = {"network_secret_sha256": text_hash(cfg["network_identity"]["network_secret"]),
              "secure_mode": secure["enabled"], "flags": cfg["flags"], "listeners": cfg["listeners"],
              "peers": [peer["uri"] for peer in cfg.get("peer", [])],
              "ca_sha256": None, "leaf_sha256": None}
    if role == "client":
        pin = cfg["peer"][0]["peer_public_key"]
        result["ca_sha256"] = pilot.digest(Path(tls["ca_certificate"]))
    else:
        # Derive the public key from the key in this process's config before discarding the latter.
        private = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(secure["local_private_key"]))
        raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pin = base64.b64encode(raw).decode("ascii")
        result["leaf_sha256"] = pilot.digest(Path(tls["certificate"]))
    result["pin_sha256"] = text_hash(pin)
    return result


def process_record(process, role, ns, log, folder, executable, staged_hash):
    pid = process.pid
    proc = Path("/proc") / str(pid)
    args = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
    exe = proc / "exe"
    env = dict(item.split(b"=", 1) for item in (proc / "environ").read_bytes().split(b"\0") if item)
    values = {name: os.fsdecode(env[os.fsencode(name)]) for name in (ECH_CLIENT, ECH_SERVER, ECH_KEY)
              if os.fsencode(name) in env}
    cfg = current_config(Path(args[args.index("--config-file") + 1]), role)
    actual_pid_ns = (proc / "ns/net").stat().st_ino
    expected_ns = (Path("/var/run/netns") / ns).stat().st_ino
    sockets = pilot.CMD("ss", "-H", "-lntup", ns=ns)
    (folder / f"listeners-{role}.txt").write_text(sockets.stdout)
    ns_info = []
    for ident in pilot.CMD("ip", "netns", "pids", ns).stdout.split():
        member = Path("/proc") / ident
        try:
            ns_info.append({"pid": int(ident), "exe": os.readlink(member / "exe"),
                            "netns_inode": (member / "ns/net").stat().st_ino})
        except FileNotFoundError:
            continue
    pilot.write_json(folder / f"namespace-{role}.json", ns_info)
    config_env = ECH_CLIENT if role == "client" else ECH_SERVER
    return {**cfg, "pid": pid, "exe": os.readlink(exe), "argv0": args[0],
            "binary": executable.name, "sha256": staged_hash, "samefile": exe.samefile(executable),
            "netns_inode": actual_pid_ns, "namespace_inode": expected_ns, "env_names": sorted(values),
            "ech_config_sha256": pilot.digest(Path(values[config_env])) if config_env in values else None,
            "events": public_log(log, folder / f"tls-{role}.log")}


def measured_overlay(original, material, staged, names, work, folder, keys, noise, secret, row):
    variant, negative = row["variant"], row.get("negative")
    if variant not in ("baseline", "candidate") or negative not in (None, "stale", "wrong-ca", "wrong-peer"):
        raise ValueError("unregistered WSS variant or negative")
    if negative and (variant != "candidate" or row["arm"] != "off"):
        raise ValueError("negative controls require a candidate with OFF policy")
    active, stale, wrong_ca, wrong_pin = material
    binary = pilot.HERE / ("candidate-core" if variant == "candidate" else "core")
    processes = {}
    native = {"variant": variant, "negative": negative, "inner_name": pilot.HOST,
              "outer_name": ech_material.PUBLIC_NAME if variant == "candidate" else pilot.HOST,
              "processes": processes}
    original_config, original_launch = pilot.wss.config, pilot.wss.launch

    def scoped_config(directory, side, mode, shared, certs, peer_keys, serial, **kwargs):
        if side == 0 and negative == "wrong-ca":
            certs = (wrong_ca, *certs[1:])
        if side == 0 and negative == "wrong-peer":
            peer_keys = (peer_keys[0], wrong_pin)
        return original_config(directory, side, mode, shared, certs, peer_keys, serial, **kwargs)

    def scoped_launch(stack, ns, log, *args):
        if args[0] != pilot.CORE:
            return original_launch(stack, ns, log, *args)
        role = ROLES[names[:2].index(ns)]
        if log.name != f"peer-{ROLES.index(role)}.log":
            raise RuntimeError("unexpected peer launch")
        env = ["env", "-u", ECH_CLIENT, "-u", ECH_SERVER, "-u", ECH_KEY]
        if variant == "candidate":
            if role == "client":
                configs = stale if negative == "stale" else active
                env.append(f"{ECH_CLIENT}={configs / 'ech-config-list.bin'}")
            else:
                env.extend([f"{ECH_SERVER}={active / 'ech-config.bin'}", f"{ECH_KEY}={active / 'ech-private.bin'}"])
        proc = original_launch(stack, ns, log, *env, str(binary), *args[1:], "--console-log-level", "info")

        def finish():
            processes[role] = process_record(proc, role, ns, log, folder, binary, staged[binary.name])

        stack.callback(finish)
        return proc

    row["native_wss"] = "native-wss.json"
    try:
        with patch.object(pilot.wss, "config", scoped_config), patch.object(pilot.wss, "launch", scoped_launch):
            return original(names, work, folder, keys, noise, secret, row)
    finally:
        pilot.write_json(folder / "native-wss.json", native)


def main():
    inputs = json.loads((pilot.HERE / "inputs.json").read_text())
    schedule = json.loads((pilot.HERE / "schedule.json").read_text())
    if not schedule or any(row["protocol"] != "wss" for row in schedule):
        raise ValueError("expected a registered WSS schedule")
    staged = inputs["staged_sha256"]
    for name in ("core", "cli", "candidate-core"):
        if name not in staged:
            raise ValueError(f"unregistered executable {name}")
    negatives = {row.get("negative") for row in schedule}
    original_certs, original_overlay = pilot.certs, pilot.overlay
    material = None

    def certs(directory):
        nonlocal material
        keys, material = public_material(directory, original_certs, negatives)
        return keys

    def overlay(*args):
        return measured_overlay(original_overlay, material, staged, *args)

    with patch.object(pilot, "certs", certs), patch.object(pilot, "overlay", overlay):
        return pilot.main()


if __name__ == "__main__":
    main()
