#!/usr/bin/env python3
"""Exercise ECH rotation across two EasyTier processes inside one offline VM."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import wss_guest as native


pilot = native.pilot
lab, wss = pilot.lab, pilot.wss
clock = time.monotonic_ns
BUFFER = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"


def progress(value):
    with open("/dev/ttyAMA0", "w") as console:
        print("DPI0 rotation", value, file=console, flush=True)


def log_size(path):
    return path.stat().st_size if path.exists() else 0


def sanitized_segment(source, position, destination, temporary):
    with source.open("rb") as stream:
        stream.seek(position)
        temporary.write_bytes(stream.read())
    return native.public_log(temporary, destination)


class Rotation:
    def __init__(self, names, private, doc):
        self.names = names
        self.private = private
        self.doc = doc
        self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.stack = ExitStack()
        self.running = {}
        self.rows = []
        self.processes = {}
        self.updates = []
        self.identities = wss.noise_key(private)
        self.secret = secrets.token_hex(16)
        self.keys, material = native.public_material(
            private, pilot.certs, {"wrong-ca", "wrong-peer"}
        )
        self.material = dict(zip(("A", "B"), material[:2], strict=True))
        self.wrong_ca, self.wrong_peer = material[2:]
        self.client_config_list = private / "client-ech-list.bin"
        self.scenario_root = pilot.OUT / "scenarios"
        self.scenario_root.mkdir()
        self.executable = pilot.HERE / "core"
        public = pilot.OUT / "public"
        for label, material_dir in self.material.items():
            shutil.copyfile(material_dir / "ech-config.bin", public / f"{label}-config.bin")
            shutil.copyfile(material_dir / "ech-config-list.bin", public / f"{label}-list.bin")
        for alias in ("ech-config.bin", "ech-config-list.bin", "stale-ech-config-list.bin"):
            (public / alias).unlink()

    def apply_client_config(self, label):
        temp = self.client_config_list.with_suffix(".tmp")
        shutil.copyfile(self.material[label] / "ech-config-list.bin", temp)
        temp.replace(self.client_config_list)
        return clock()

    def start(self, role, label, name, wrong=None):
        idx = native.ROLES.index(role)
        ns = self.names[idx]
        certs = (self.wrong_ca, *self.keys[1:]) if wrong == "ca" else self.keys
        noise = (self.identities[0], self.wrong_peer) if wrong == "peer" else self.identities
        cfg = wss.config(self.private, idx, "direct", self.secret, certs, noise, name, host=pilot.HOST)
        log = self.private / f"{name}.log"
        env = ["env", "-u", native.ECH_CLIENT, "-u", native.ECH_SERVER, "-u", native.ECH_KEY, "-u", BUFFER]
        if role == "server":
            material = self.material[label]
            config = material / "ech-config.bin"
            env.extend((f"{native.ECH_SERVER}={config}", f"{native.ECH_KEY}={material / 'ech-private.bin'}",
                        f"{BUFFER}=16384"))
        else:
            self.apply_client_config(label)
            config = self.client_config_list
            env.append(f"{native.ECH_CLIENT}={config}")
        start = clock()
        process = wss.launch(
            self.stack, ns, log, *env, str(self.executable), "--config-file", str(cfg),
            "--state-dir", str(self.private / f"{role}.state"), "--rpc-portal", lab.RPC,
            "--console-log-level", "debug",
        )
        proc = Path("/proc") / str(process.pid)

        def loaded():
            try:
                return (proc / "exe").samefile(self.executable)
            except FileNotFoundError:
                return False

        if not lab.wait_for(loaded, 3, (process,)):
            raise RuntimeError(f"{name} did not exec the registered EasyTier build")
        environment = dict(
            entry.split(b"=", 1) for entry in (proc / "environ").read_bytes().split(b"\0") if entry
        )
        env_buffer = environment.get(os.fsencode(BUFFER))
        if env_buffer != (b"16384" if role == "server" else None):
            raise RuntimeError(f"unexpected {role} buffer environment")
        self.running[role] = (name, process, log)
        self.processes[name] = {
            "role": role, "pid": process.pid, "proc_start_ticks": int(
                (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
            ),
            "netns_inode": (proc / "ns/net").stat().st_ino,
            "start_mono_ns": start, "ready_mono_ns": None, "stop_order_mono_ns": None,
            "exited_mono_ns": None, "returncode": None, "sha256": pilot.digest(proc / "exe"),
            "trust": native.current_config(cfg, role), "config_label": label,
            "ech_config_sha256": pilot.digest(config), "write_buffer_bytes": int(env_buffer or 0),
        }
        return name

    def ready_server(self):
        name, process, _ = self.running["server"]
        if not lab.wait_for(lambda: lab.port_listens(self.names[1], "wss", wss.PORT), 8, (process,)):
            raise RuntimeError(f"{name} did not listen")
        self.processes[name]["ready_mono_ns"] = clock()

    def stop(self, role):
        if role not in self.running:
            return
        name, process, _ = self.running.pop(role)
        self.processes[name]["stop_order_mono_ns"] = clock()
        lab.stop(process)
        self.processes[name]["exited_mono_ns"] = clock()
        self.processes[name]["returncode"] = process.returncode

    def probe(self, scenario, index, temporary):
        started = clock()
        nonce = f"dpi-wss-rotation/{self.boot_id}/{scenario}/{index}"
        tunnels = [lab.active_tunnels(ns, pilot.CLI) for ns in self.names]
        probe = {"started_ns": started, "finished_ns": None, "nonce": nonce, "status": "no-wss",
                 "tunnels": tunnels, "routes": [], "a_to_b": None, "b_to_a": None}
        if [[t["tunnel_type"] for t in items] for items in tunnels] == [["wss"], ["wss"]]:
            try:
                with ExitStack() as cleanup:
                    routes, to_server, to_client = wss.transfer(cleanup, self.names, temporary, nonce)
                probe.update(routes=routes, a_to_b=to_server, b_to_a=to_client, status="delivered")
            except (subprocess.SubprocessError, OSError, RuntimeError, ValueError):
                probe["status"] = "tun-probe-failed"
        probe["finished_ns"] = clock()
        if probe["status"] == "delivered":
            for name in (self.running["client"][0], self.running["server"][0]):
                process = self.processes[name]
                if process["ready_mono_ns"] is None:
                    process["ready_mono_ns"] = probe["a_to_b"]["first_byte_monotonic_ns"]
        return probe

    def start_capture(self, folder):
        log = folder / "tcp-syn.txt"
        process = lab.start(
            self.names[0], log, "tcpdump", "-tt", "-l", "-nn", "-i", lab.UPLINK,
            "tcp", "dst", "port", str(wss.PORT), "and",
            "tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn",
        )
        self.stack.callback(lab.stop, process, signal.SIGINT)
        if not lab.wait_for(lambda: "listening on" in log.read_text(), 2, (process,)):
            raise RuntimeError("TCP reconnect recorder not ready")
        return process

    def observe(self, case, positive, begin, positions, capture, folder, delivery_start=None):
        spec = self.doc["observations"]
        deadline = begin + spec["recovery_deadline_ns" if positive else "negative_window_ns"]
        probes = []
        while clock() < deadline:
            for role, (name, process, _) in self.running.items():
                if process.poll() is not None:
                    raise RuntimeError(f"{role} {name} stopped during {case}")
            probe = self.probe(case, len(probes) + 1, self.private)
            probes.append(probe)
            if positive and probe["status"] == "delivered":
                break
            tick = max(probe["started_ns"] + spec["probe_interval_ns"], clock())
            time.sleep(max(0, min(deadline, tick) - clock()) / 1e9)
        finish = clock()
        lab.stop(capture, signal.SIGINT)
        if capture.returncode or "0 packets dropped by kernel" not in (folder / "tcp-syn.txt").read_text():
            raise RuntimeError(f"TCP reconnect capture incomplete in {case}")
        logs = {}
        names = {}
        for role, (name, _, logfile) in self.running.items():
            names[role] = name
            logs[role] = sanitized_segment(
                logfile, positions.get(name, 0), folder / f"tls-{role}.log", self.private / "log-segment"
            )
        client = self.processes[names["client"]]
        server = self.processes[names["server"]]
        row = {
            "id": case, **names, "start_ns": begin, "end_ns": finish,
            "delivery_deadline_start_ns": delivery_start if delivery_start is not None else client["start_mono_ns"],
            "client_ech_config_sha256": pilot.digest(self.client_config_list),
            "server_ech_config_sha256": server["ech_config_sha256"],
            "logs": logs, "probes": probes,
        }
        print(case, len(probes), sum(p["status"] == "delivered" for p in probes), flush=True)
        return row

    def scenario(self, case, client_label=None, server_label=None, wrong=None, *, positive=True):
        progress(case)
        folder = self.scenario_root / case
        folder.mkdir()
        positions = {name: log_size(log) for name, _, log in self.running.values()}
        capture = self.start_capture(folder)
        begin = clock()
        if client_label is not None:
            self.stop("client")
        if server_label is not None:
            self.stop("server")
            self.start("server", server_label, f"{case}-server")
            self.ready_server()
        if client_label is not None:
            self.start("client", client_label, f"{case}-client", wrong)
        if not positive:
            # Observe the full rejection window after the target server and client are running.
            begin = clock()
        row = self.observe(case, positive, begin, positions, capture, folder)
        self.rows.append(row)

    def try_live_update(self):
        case = "updated-live-bb"
        progress(case)
        folder = self.scenario_root / case
        folder.mkdir()
        positions = {name: log_size(log) for name, _, log in self.running.values()}
        capture = self.start_capture(folder)
        begin = self.apply_client_config("B")
        self.updates.append(self.observe(case, True, begin, positions, capture, folder, delivery_start=begin))
        # Fresh A and B run unchanged after this diagnostic.

    def run(self):
        with self.stack:
            try:
                self.scenario("baseline-aa", "A", "A")
                self.scenario("stale-live-ab", server_label="B", positive=False)
                self.try_live_update()
                self.scenario("stale-fresh-ab", "A", positive=False)
                self.scenario("updated-bb", "B")
                self.scenario("wrong-ca-bb", "B", wrong="ca", positive=False)
                self.scenario("wrong-peer-bb", "B", wrong="peer", positive=False)
                self.scenario("restored-bb", "B")
                self.scenario("rollback-aa", "A", "A")
            finally:
                self.stop("client")
                self.stop("server")


def main(block):
    interfaces = sorted(path.name for path in Path("/sys/class/net").iterdir())
    if os.geteuid() != 0 or interfaces != ["lo"]:
        raise RuntimeError("rotation requires an offline disposable guest")
    os.umask(0o077)
    source = pilot.HERE / "inputs.json"
    doc = json.loads(source.read_text())
    if block not in doc["blocks"]:
        raise ValueError(f"block was not registered: {block}")
    for name, digest in doc["staged_sha256"].items():
        if pilot.digest(pilot.HERE / name) != digest:
            raise RuntimeError(f"staged SHA mismatch: {name}")
    shutil.copyfile(source, pilot.OUT / source.name)
    with pilot.topology() as names, tempfile.TemporaryDirectory(prefix="wss-rotation-keys-") as directory:
        # The reused private topology queues packets for phase 1. This experiment runs on its clean path.
        pilot.CMD("iptables", "-D", "FORWARD", "-j", "NFQUEUE", "--queue-num", "0", ns=names[2])
        fixture = Rotation(names[:2], Path(directory), doc)
        fixture.run()
        pilot.write_json(pilot.OUT / "rotation.json", {
            "schema": 1, "block": block, "boot_id": fixture.boot_id, "initial_interfaces": interfaces,
            "core_sha256": doc["core_sha256"], "processes": fixture.processes, "scenarios": fixture.rows,
            "client_update": fixture.updates,
        })
    pilot.write_json(pilot.OUT / "manifest.json", {
        "schema": 1, "sha256": {file.relative_to(pilot.OUT).as_posix(): pilot.digest(file)
                               for file in sorted(pilot.OUT.rglob("*")) if file.is_file()},
    })


if __name__ == "__main__":
    main(sys.argv[1])
