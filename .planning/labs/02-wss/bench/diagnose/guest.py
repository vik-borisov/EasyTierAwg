#!/usr/bin/env python3
"""Replay the registered three-mode diagnostic on the historical clean WSS topology."""
import base64
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time
import tomllib
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

import historic_lab as fixture
import proc_profile

SEED = Path("/run/lab-seed")
MATERIAL = SEED / "material"
OUT = Path.cwd() / "evidence"
ENV = ("EASYTIER_LAB_WSS_ECH_CONFIG", "EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY")
PUBLIC = ("ca.pem", "leaf.pem", "noise-public", "ech/ech-config.bin", "ech/ech-config-list.bin")
CAPTURE = ("tcp port 4433 and ((tcp[tcpflags] & tcp-syn) != 0 or "
           "(src port 4433 and tcp[((tcp[12]&0xf0)>>2)] = 22 and "
           "tcp[((tcp[12]&0xf0)>>2)+5] = 2))")


def write(path, obj):
    with path.open("x") as sink:
        json.dump(obj, sink, indent=2, sort_keys=True)
        sink.write("\n")


def digest(path):
    return fixture.lab.sha256(Path(path))


def text_hash(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def process_record(proc, role, ns, log, folder, executable):
    root = Path("/proc") / str(proc.pid)
    argv = (root / "cmdline").read_bytes().split(b"\0")
    config = Path(os.fsdecode(argv[argv.index(b"--config-file") + 1]))
    with config.open("rb") as stream:
        cfg = tomllib.load(stream)
    env = dict(item.split(b"=", 1) for item in (root / "environ").read_bytes().split(b"\0") if item)
    env_keys = sorted(k for k in ENV if os.fsencode(k) in env)
    ech = ENV[0 if role == "client" else 1]
    ech_hash = digest(os.fsdecode(env[os.fsencode(ech)])) if ech in env_keys else None
    tls = cfg["transport_tls"]
    if role == "client":
        pin = cfg["peer"][0]["peer_public_key"]
    else:
        key = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(cfg["secure_mode"]["local_private_key"]))
        pin = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                              serialization.PublicFormat.Raw)).decode("ascii")
    # Keep only application-generated ECH markers. Ordinary startup logs may contain secrets.
    with log.open(errors="replace") as stream, (folder / (role + ".log")).open("x") as public:
        for line in stream:
            if "wss_ech=accepted" in line:
                marker = line[line.index("wss_ech=accepted"):].strip()
                public.write(marker + "\n")
    return {"pid": proc.pid, "exe": os.readlink(root / "exe"), "sha256": digest(root / "exe"),
            "samefile": (root / "exe").samefile(executable), "netns_inode": (root / "ns/net").stat().st_ino,
            "namespace_inode": (Path("/var/run/netns") / ns).stat().st_ino, "env_names": env_keys,
            "ech_config_sha256": ech_hash, "ca_sha256": digest(tls["ca_certificate"]) if role == "client" else None,
            "leaf_sha256": digest(tls["certificate"]) if role == "server" else None,
            "pin_sha256": text_hash(pin), "secure_mode": cfg["secure_mode"]["enabled"], "flags": cfg["flags"],
            "network_secret_sha256": text_hash(cfg["network_identity"]["network_secret"]),
            "listeners": cfg["listeners"], "peers": [p["uri"] for p in cfg.get("peer", [])]}


def measure(slot, reg, keys, binaries, certs, bodies, expected):
    root = OUT / "slots" / slot["id"]
    root.mkdir()
    mode = reg["modes"][slot["mode"]]
    sessions, processes, records, times = {}, {}, {}, {}
    original_launch, original_ready = fixture.wss.launch, fixture.ready_tunnels
    original_command, original_node, original_topology = fixture.lab.command, fixture.start_node, fixture.topology
    profile = {"clock_ticks": os.sysconf("SC_CLK_TCK"), "before": {}, "after": {}, "socket": {}, "trace": {}}
    fixed_secret = (MATERIAL / "network-secret").read_text()

    @contextmanager
    def topology():
        with original_topology() as (names, routes):
            cap = fixture.lab.start(names[1], root / "tcpdump.log", "tcpdump", "--immediate-mode", "-Z", "root", "-B", "4096",
                                    "-i", fixture.lab.UPLINK, "-p", "-s", "0", "-U", "-w",
                                    str(root / "serverhello.pcap"), CAPTURE)
            try:
                if not fixture.lab.wait_for(lambda: "listening on" in (root / "tcpdump.log").read_text(), 4, (cap,)):
                    raise RuntimeError("passive ServerHello capture did not start")
                yield names, routes
            finally:
                try:
                    if "server" in sessions:
                        def has_server_hello():
                            try:
                                for frame in fixture.pcap_packets(root / "serverhello.pcap"):
                                    packet = fixture.tcp_packet(frame)
                                    if packet:
                                        source, dest, _, _, data, _ = packet
                                        pair = (f"{source[0]}:{source[1]}", f"{dest[0]}:{dest[1]}")
                                        if (pair == sessions["server"] and data[:1] == b"\x16" and
                                                data[5:6] == b"\x02"):
                                            return True
                            except (OSError, ValueError):
                                pass
                            return False
                        if not fixture.lab.wait_for(has_server_hello, 3, (cap,)):
                            raise ValueError("no ServerHello capture for admitted TCP socket")
                finally:
                    fixture.lab.stop(cap, signal.SIGINT)

    def launch(stack, ns, log, *args):
        names = {"peer-0.log": "client", "peer-1.log": "server"}
        role = names.get(log.name)
        if not role:
            return original_launch(stack, ns, log, *args)
        env = ["env", "-u", ENV[0], "-u", ENV[1], "-u", ENV[2]]
        if mode[role + "_ech"]:
            if role == "client":
                env += [f"{ENV[0]}={MATERIAL / 'ech/ech-config-list.bin'}"]
            else:
                env += [f"{ENV[1]}={MATERIAL / 'ech/ech-config.bin'}", f"{ENV[2]}={MATERIAL / 'ech/ech-private.bin'}"]
        proc = original_launch(stack, ns, log, *env, *args, "--console-log-level", "info")
        processes[role] = (proc, ns)

        def finish():
            records[role] = process_record(proc, role, ns, log, root, args[0])

        stack.callback(finish)
        return proc

    def node(stack, names, directory, side, binary, cert, unused_noise, unused_secret):
        return original_node(stack, names, directory, side, binary, cert, keys, fixed_secret)

    def ready(names, cli):
        result = original_ready(names, cli)
        if result:
            times["admitted_ns"] = time.monotonic_ns()
            remote_host, client_port = fixture.tunnel_address(result)
            client = f"{fixture.CLIENT}:{client_port}"
            server = f"{remote_host}:{fixture.PORT}"
            sessions.update(client=(client, server), server=(server, client))
        return result

    def command(*argv, **kwargs):
        if len(argv) < 3 or Path(argv[1]).name != "transfer.py" or argv[2] != "client":
            return original_command(*argv, **kwargs)
        traces = {}
        if slot["kind"] == "profile":
            for role, (proc, ns) in processes.items():
                socket = proc_profile.selected_socket(proc, ns, *sessions[role])
                profile["socket"][role] = socket
                traces[role] = proc_profile.prepare_trace(proc.pid, socket["fd"])
            profile["before"] = {role: proc_profile.snapshot(proc.pid) for role, (proc, _) in processes.items()}
        times["transfer_start_ns"] = time.monotonic_ns()
        try:
            return original_command(*argv, **kwargs)
        finally:
            times["transfer_end_ns"] = time.monotonic_ns()
            if slot["kind"] == "profile":
                profile["after"] = {role: proc_profile.snapshot(proc.pid) for role, (proc, _) in processes.items()}
                profile["trace"] = {role: proc_profile.finish_trace(trace) for role, trace in traces.items()}

    opts = SimpleNamespace(condition="clean", fault="drop", payload_bytes=reg["sizes"][slot["workload"]],
                           late_seconds=8, deadline_seconds=4)
    order = fixture.ADDRESSES if slot["group"] % 2 else fixture.ADDRESSES[::-1]
    selection = ("clean", slot["group"], mode["build"], order)
    try:
        with ExitStack() as stack:
            for owner, name, value in ((fixture, "topology", topology), (fixture, "start_node", node),
                                       (fixture.wss, "launch", launch), (fixture.wss, "noise_key", lambda _: keys),
                                       (fixture, "ready_tunnels", ready), (fixture.lab, "command", command)):
                stack.enter_context(patch.object(owner, name, value))
            row = fixture.run_trial(opts, root, selection, certs, binaries[mode["build"]], bodies, expected)
    except Exception as error:
        row = {"ok": False, "stage": "instrument-error", "error": f"{type(error).__name__}: {error}"}
    write(root / "row.json", {**slot, **row, **times})
    write(root / "processes.json", records)
    if slot["kind"] == "profile":
        write(root / "profile.json", profile)
    print(slot["id"], row.get("ok"), row.get("stage"), flush=True)


def main():
    if "--wss-probe" in sys.argv:
        return fixture.main()
    block = (SEED / "block").read_text()
    reg = json.loads((SEED / "registration.json").read_text())
    binaries = {role: {kind: str(Path.cwd() / (role + "-" + kind)) for kind in ("core", "cli")}
                for role in ("main", "candidate")}
    exe_hashes = {role: {"easytier-" + k: digest(v) for k, v in apps.items()} for role, apps in binaries.items()}
    pub = OUT / "public"
    pub.mkdir()
    for src in PUBLIC:
        shutil.copyfile(MATERIAL / src, pub / Path(src).name)
    hashes = {p.name: digest(p) for p in pub.iterdir()}
    scripts = {name: digest(SEED / name) for name in reg["guest_scripts_sha256"]}
    if (scripts != reg["guest_scripts_sha256"] or hashes != reg["materials"][block]
            or any(exe_hashes[k] != reg["builds"][k]["executables"] for k in binaries)):
        raise ValueError("staged input hashes differ from the registration")
    tmp = os.statvfs(os.environ["TMPDIR"])
    write(OUT / "meta.json", {"block": block, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
          "registration_sha256": digest(SEED / "registration.json"), "guest_scripts_sha256": scripts,
          "executables": exe_hashes, "materials": hashes, "vcpus": os.cpu_count(),
          "tmpdir": os.environ["TMPDIR"], "scratch_free_bytes": tmp.f_bavail * tmp.f_frsize,
          "initial_interfaces": sorted(x.name for x in Path("/sys/class/net").iterdir())})
    (OUT / "slots").mkdir()
    keys = tuple((MATERIAL / name).read_text() for name in ("noise-private", "noise-public"))
    certs = tuple(MATERIAL / name for name in ("ca.pem", "leaf.pem", "leaf.key"))
    fixture.preflight(OUT, certs, binaries)
    with tempfile.TemporaryDirectory() as work:
        data = {}
        for workload, size in reg["sizes"].items():
            directory = Path(work) / workload
            directory.mkdir()
            data[workload] = fixture.make_bodies(directory, reg["seeds"][block], workload, size)
        for slot in reg["schedule"][block]:
            measure(slot, reg, keys, binaries, certs, *data[slot["workload"]])


if __name__ == "__main__":
    main()
