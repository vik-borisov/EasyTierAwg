#!/usr/bin/env python3
"""Measure registered QUIC pairs in a disposable offline guest."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

import dpi0_lab as lab
import cost_fixture as fixture

HERE = Path.cwd()
OUT = HERE / "evidence"
clock = time.monotonic_ns
lab.TUNNEL_PORT = 443


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def attestation(process, namespace, binary, config):
    proc = Path("/proc") / str(process.pid)
    if not (proc / "exe").samefile(binary):
        raise RuntimeError("live core differs from staged binary")
    cfg = tomllib.loads(config.read_text())
    return {
        "pid": process.pid, "sha256": digest(proc / "exe"),
        "netns_inode": (proc / "ns/net").stat().st_ino,
        "assigned_namespace": (Path("/var/run/netns") / namespace).stat().st_ino,
        "secret_sha256": hashlib.sha256(cfg["network_identity"]["network_secret"].encode("ascii")).hexdigest(),
        "secure": cfg.get("secure_mode", {}).get("enabled", False),
        "peer_pin_sha256": None, "flags": cfg["flags"], "listeners": cfg["listeners"],
        "peers": [peer["uri"] for peer in cfg.get("peer", [])],
    }


def launch_node(stack, names, private, side, binary, secret):
    config = lab.node_config(private, side, "quic", secret)
    process = fixture.launch(
        stack, names[side], private / f"node-{side}.log", str(binary),
        "--config-file", str(config), "--state-dir", str(private / f"state-{side}"),
        "--rpc-portal", lab.RPC, "--console-log-level", "info",
    )
    return process, config


def measure(slot, names, private, bodies, expected, spec, secret):
    workload = "short" if slot["workload"] == "preflight" else slot["workload"]
    size = spec["sizes"][workload]
    binary = HERE / ("candidate-core" if slot["build"] == "v2" else "core")
    before = [lab.uplink_tx_bytes(name) for name in names]
    row = {**slot, "ok": False, "stage": "listener"}
    preflight = slot["workload"] == "preflight"
    capture = OUT / "preflight" / slot["build"] if preflight else None
    if capture:
        capture.mkdir(parents=True)
    try:
        with ExitStack() as stack:
            stack.enter_context(lab.capture(
                names, capture / "wire" if capture else None,
                snaplen=65535, expression=("udp", "port", "443"),
            ))
            server, server_config = launch_node(stack, names, private, 1, binary, secret)
            if not lab.wait_for(lambda: lab.port_listens(names[1], "quic", 443), 8, (server,)):
                raise RuntimeError("QUIC listener did not start")
            def tun_ready():
                addresses = lab.command("ip", "-n", names[1], "-4", "addr", "show",
                                        "dev", lab.TUN, check=False).stdout
                return f"inet {lab.INNER[1]}/" in addresses
            if not lab.wait_for(tun_ready, 8, (server,)):
                raise RuntimeError("server TUN did not appear")
            receiver_log = private / "transfer.log"
            command = (sys.executable, str(HERE / "transfer.py"))
            receiver = fixture.launch(
                stack, names[1], receiver_log, *command, "server", lab.INNER[1], lab.INNER[0],
                str(lab.APP_PORT), str(bodies["server"]), str(size), str(spec["bounds"]["socket_timeout_s"]),
            )
            if not lab.wait_for(lambda: receiver_log.read_text().startswith("READY\n"), 4, (server, receiver)):
                raise RuntimeError("TUN application responder did not start")
            row["start_ns"] = clock()
            client, client_config = launch_node(stack, names, private, 0, binary, secret)
            row["stage"] = "overlay-admission"
            row["tunnels"] = [lab.wait_for(lambda: lab.active_tunnels(ns, str(HERE / "cli")), 10,
                                           (server, client)) or [] for ns in names]
            if [[peer["tunnel_type"] for peer in view] for view in row["tunnels"]] != [["quic"], ["quic"]]:
                raise RuntimeError("QUIC peer not admitted")
            row["routes"] = [
                lab.command("ip", "-n", ns, "-4", "route", "get", lab.INNER[1-side]).stdout.strip()
                for side, ns in enumerate(names)
            ]
            row["stage"] = "tun-delivery"
            response = lab.command(
                *command, "client", lab.INNER[0], lab.INNER[1], str(lab.APP_PORT),
                str(bodies["client"]), str(size), str(spec["bounds"]["socket_timeout_s"]),
                ns=names[0], timeout=spec["bounds"]["app_timeout_s"],
            )
            if receiver.wait(8):
                raise RuntimeError("TUN application responder failed")
            row["a_to_b"] = json.loads(receiver_log.read_text().splitlines()[-1])
            row["b_to_a"] = json.loads(response.stdout)
            for key, sender in (("a_to_b", "client"), ("b_to_a", "server")):
                if row[key]["bytes"] != size or row[key]["sha256"] != expected[sender]:
                    raise RuntimeError("wrong payload size or digest")
            row["wire_tx_bytes"] = [lab.uplink_tx_bytes(ns)-start for ns, start in zip(names, before)]
            # Hashing the ELF and collecting configuration proof is outside both
            # the payload clock interval and the recorded uplink counter window.
            row["attestation"] = {
                "server": attestation(server, names[1], binary, server_config),
                "client": attestation(client, names[0], binary, client_config),
            }
            row.update(stage="complete", ok=True)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        # Node logs and configs may contain secrets, so retain only a bounded error class.
        row["error"] = type(error).__name__
    if capture:
        for side, label in (("a", "left"), ("b", "right")):
            for suffix in ("pcap", "tcpdump.log"):
                (capture / f"wire-{side}.{suffix}").rename(capture / f"{label}.{suffix}")
        write(capture / "row.json", {
            "client_ip": lab.OUTER[0], "server_ip": lab.OUTER[1], "server_port": 443,
            "application": {"delivered": row["ok"], "tunnels": row.get("tunnels", [[], []])},
        })
    return row


def main(series):
    if os.geteuid() or sorted(os.listdir("/sys/class/net")) != ["lo"]:
        raise RuntimeError("offline disposable guest required")
    os.umask(0o077)
    spec = json.loads((HERE / "inputs.json").read_text())
    plan = spec["series"][series]
    for name, expected in spec["staged_sha256"].items():
        if digest(HERE / name) != expected:
            raise RuntimeError("staged input changed")
    OUT.mkdir(exist_ok=True)
    shutil.copyfile(HERE / "inputs.json", OUT / "inputs.json")
    write(OUT / "guest-runtime.json", {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "initial_interfaces": ["lo"], "vcpus": os.cpu_count(),
    })
    scratch = Path("/dev/shm/quic-cost")
    scratch.mkdir(mode=0o700)
    if shutil.disk_usage(scratch).free < 768 * 1024**2:
        raise RuntimeError("insufficient private tmpfs for fixtures")
    with tempfile.TemporaryDirectory(dir=scratch) as payload_dir, lab.isolated_link(False) as names:
        for ns in names:
            lab.command("ethtool", "-K", lab.UPLINK, "gro", "off", "gso", "off", "tso", "off", ns=ns)
            lab.command("ethtool", "-K", lab.UPLINK, "tx-udp-segmentation", "off", ns=ns)
        bodies, hashes = fixture.fixtures(Path(payload_dir), plan["seed"], spec["sizes"])
        write(OUT / "lab-manifest.json", {
            "schema": 1, "series": series, "seed": plan["seed"], "counts": plan["counts"],
            "sizes": spec["sizes"], "slots": plan["slots"], "payload_sha256": hashes,
            "secure_mode": False, "port": 443, "mtu": 1280,
            "disabled_offloads": ["gro", "gso", "tso", "tx-udp-segmentation"],
        })
        secrets_by_pair = {}
        with (OUT / "trials.jsonl").open("x") as stream:
            for slot in plan["slots"]:
                key = (slot["workload"], slot["trial"])
                secret = secrets_by_pair.setdefault(key, secrets.token_hex(16))
                workload = "short" if slot["workload"] == "preflight" else slot["workload"]
                with tempfile.TemporaryDirectory(dir=scratch) as temporary:
                    row = measure(slot, names, Path(temporary), bodies[workload],
                                  hashes[workload], spec, secret)
                print(json.dumps(row, sort_keys=True), file=stream, flush=True)
                with open("/dev/ttyAMA0", "w") as console:
                    print("DPI0 cost", slot, "ok", row["ok"], file=console, flush=True)
                if slot["workload"] == "preflight" and not row["ok"]:
                    raise RuntimeError("preflight failed before measured series")
    allowed = {"inputs.json", "guest-runtime.json", "lab-manifest.json", "trials.jsonl", "lab.log"}
    allowed.update(f"preflight/{arm}/{name}" for arm in ("v1", "v2") for name in (
        "left.pcap", "right.pcap", "left.tcpdump.log", "right.tcpdump.log", "row.json"))
    exported = {p.relative_to(OUT).as_posix(): p for p in OUT.rglob("*") if p.is_file()}
    # Successful script execution writes progress directly to the serial console.
    # The outer launcher's redirected log therefore contains no process output.
    if (OUT / "lab.log").stat().st_size:
        raise RuntimeError("unexpected guest output requires review before export")
    if set(exported) != allowed or any(p.is_symlink() for p in exported.values()):
        raise RuntimeError("unexpected evidence file type or inventory")
    write(OUT / "manifest.json", {
        "schema": 1, "sha256": {name: digest(path) for name, path in sorted(exported.items())},
    })


if __name__ == "__main__":
    main(sys.argv[1])
