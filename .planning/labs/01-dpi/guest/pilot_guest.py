#!/usr/bin/env python3
"""Measure a predeclared sequence; requires the no-NIC disposable QEMU guest."""

from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab
import dpi1_lab as wss

HERE = Path(__file__).resolve().parent
OUT = HERE / "evidence"
lab.OUTER = ("192.0.2.1", "198.51.100.2")
lab.TUNNEL_PORT = wss.PORT = 443
HOST = "wss.dpi.test"
PY = sys.executable
CORE, CLI, H3 = (str(HERE / n) for n in ("core", "cli", "h3-control"))
CMD = lab.command


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def clock():
    lo = time.monotonic_ns()
    wall = time.time_ns()
    hi = time.monotonic_ns()
    return {"mono_ns": (lo + hi) // 2, "real_ns": wall, "error_ns": (hi - lo + 1) // 2}


def certs(folder):
    # Reuse the existing test CA/leaf key; the leaf also covers the HTTP/3 IP and negative SNI names.
    ca, cert, key = wss.pki(folder)
    ext = folder / "leaf.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:wss.dpi.test,DNS:control.dpi.test,"
                   f"DNS:prefix.wss.dpi.test,IP:{lab.OUTER[1]}\n")
    CMD("openssl", "x509", "-req", "-in", str(folder / "leaf.csr"), "-CA", str(ca),
        "-CAkey", str(folder / "ca.key"), "-CAcreateserial", "-out", str(cert), "-days", "1",
        "-extfile", str(ext))
    return ca, cert, key


@contextmanager
def topology():
    uid = uuid.uuid4().hex[:8]
    names = [f"dpi-{uid}-{suffix}" for suffix in ("left", "right", "rtr")]
    with ExitStack() as cleanup:
        for ns in names:
            CMD("ip", "netns", "add", ns)
            cleanup.callback(CMD, "ip", "netns", "delete", ns)
            CMD("ip", "-n", ns, "link", "set", "lo", "up")
        for idx, (router_ip, subnet) in enumerate((("192.0.2.2", "198.51.100.0/30"),
                                                   ("198.51.100.1", "192.0.2.0/30"))):
            ns, rdev = names[idx], f"port{idx}"
            CMD("ip", "-n", ns, "link", "add", lab.UPLINK, "type", "veth", "peer", "name", rdev, "netns", names[2])
            for endpoint, dev, ip in ((ns, lab.UPLINK, lab.OUTER[idx]), (names[2], rdev, router_ip)):
                CMD("ip", "-n", endpoint, "addr", "add", f"{ip}/30", "dev", dev)
                CMD("ip", "-n", endpoint, "link", "set", dev, "mtu", "1280", "up")
                CMD("ip", "-n", endpoint, "link", "set", "dev", dev, "gso_max_segs", "1")
                if shutil.which("ethtool"):
                    CMD("ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off", ns=endpoint)
                    CMD("ethtool", "-K", dev, "tx-udp-segmentation", "off", ns=endpoint)
            CMD("ip", "-n", ns, "route", "add", subnet, "via", router_ip)
        etc = Path("/etc/netns") / names[0]
        etc.mkdir(parents=True, exist_ok=False)
        cleanup.callback(shutil.rmtree, etc)
        (etc / "hosts").write_text(f"127.0.0.1 localhost\n{lab.OUTER[1]} {HOST} control.dpi.test prefix.wss.dpi.test\n")
        if CMD("getent", "ahostsv4", HOST, ns=names[0]).stdout.split()[0] != lab.OUTER[1]:
            raise RuntimeError("incorrect WSS hostname mapping")
        CMD("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=names[2])
        CMD("iptables", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-num", "0", ns=names[2])
        yield names


def queue(ns):
    raw = CMD("cat", "/proc/net/netfilter/nfnetlink_queue", ns=ns).stdout.strip()
    rows = [line.split() for line in raw.splitlines() if int(line.split()[0]) == 0]
    if len(rows) != 1:
        raise RuntimeError("expected one bound NFQUEUE")
    counts = CMD("iptables", "-nvxL", "FORWARD", ns=ns).stdout
    rules = [line.split() for line in counts.splitlines() if "NFQUEUE" in line]
    if len(rules) != 1:
        raise RuntimeError("expected one NFQUEUE route")
    _, _, queued, _, _, qloss, uloss, *_ = rows[0]
    return {"forward_packets": int(rules[0][0]), "queued": int(queued), "queue_dropped": int(qloss),
            "user_dropped": int(uloss), "raw": raw, "iptables": counts}


def suri_config(path):
    # Preserve stock paths/parser defaults, changing only the output stanza and command-line parser setting.
    cfg = Path("/etc/suricata/suricata.yaml").read_text()
    stanza = """outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            packet: yes
            verdict: yes
        - drop:
            alerts: yes
            flows: all
            verdict: yes
        - tls
        - quic
        - flow
        - stats:
            totals: yes
"""
    new, n = re.subn(r"(?ms)^outputs:\s*\n.*?(?=^[A-Za-z][\w-]*:)", stanza, cfg, count=1)
    if n != 1:
        raise RuntimeError("unknown Suricata stock configuration layout")
    # IPS defaults can silently drop valid control flows on a parser error even in the alert arm.
    # Freeze this override in the captured YAML for both arms; only the declared policy may drop.
    new, n = re.subn(r"(?m)^(app-layer:[ \t]*(?:#.*)?\n)(?:[ \t]+(?:#[ \t]*)?error-policy:[^\n]*\n)?",
                     r"\1  error-policy: ignore\n", new, count=1)
    if n != 1:
        raise RuntimeError("could not freeze application parser error policy")
    path.write_text(new)


@contextmanager
def ips(ns, folder, config, rules):
    cmd = ["suricata", "-c", str(config), "-S", str(rules), "-l", str(folder), "-k", "none",
           "--set", "app-layer.protocols.quic.enabled=yes", "--set", "unix-command.enabled=no"]
    test = CMD(*cmd, "-T", ns=ns, check=False, timeout=30)
    (folder / "config-test.log").write_text(test.stdout + test.stderr)
    test.check_returncode()
    proc = lab.start(ns, folder / "suricata.log", *cmd, "-q", "0")
    try:
        # A registered netlink peer is required; Suricata can exit after creating the log.
        def ready():
            probe = CMD("cat", "/proc/net/netfilter/nfnetlink_queue", ns=ns, check=False)
            return probe.returncode == 0 and bool(probe.stdout.strip()) and (folder / "eve.json").is_file()
        if not lab.wait_for(ready, 20, (proc,)):
            raise RuntimeError("Suricata did not bind NFQUEUE")
        yield
        if proc.poll() is not None:
            raise RuntimeError("Suricata exited during trial")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(25)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise RuntimeError("Suricata did not flush flow logs")
        if proc.returncode:
            raise RuntimeError(f"Suricata exited {proc.returncode}; see {folder}")


def ready_log(log, marker, proc):
    if not lab.wait_for(lambda: marker in log.read_text().splitlines(), 6, (proc,)):
        raise RuntimeError(f"server not ready: {log}")


def controls(case, names, work, keys, row):
    ns_a, ns_b = names[:2]
    ca, cert, key = map(str, keys)
    remote, port = lab.OUTER[1], str(wss.PORT)
    with ExitStack() as stack:
        if case == "wg-match":
            wgkeys = []
            # The stock initiator starts when its interface and peer are configured.
            # Its first datagram may precede the userspace ping result.
            row["t0_ns"] = time.monotonic_ns()
            for index, ns in enumerate((ns_a, ns_b)):
                private = CMD("wg", "genkey").stdout.strip()
                public = subprocess.run(["wg", "pubkey"], input=private+"\n", check=True, capture_output=True,
                                        text=True).stdout.strip()
                keyfile = work / f"wg-{index}"
                keyfile.write_text(private + "\n")
                wgkeys.append(public)
                CMD("ip", "-n", ns, "link", "add", "wgtest", "type", "wireguard")
                CMD("wg", "set", "wgtest", "private-key", str(keyfile), "listen-port",
                    port if index == 1 else "46001", ns=ns)
                CMD("ip", "-n", ns, "addr", "add", f"10.28.0.{index+1}/30", "dev", "wgtest")
                CMD("ip", "-n", ns, "link", "set", "wgtest", "up")
            for idx, ns in enumerate((ns_a, ns_b)):
                endpoint = ["endpoint", f"{remote}:{port}"] if idx == 0 else []
                CMD("wg", "set", "wgtest", "peer", wgkeys[1-idx], "allowed-ips", f"10.28.0.{2-idx}/32",
                    *endpoint, ns=ns)
            reply = CMD("ping", "-n", "-c", "1", "-W", "3", "10.28.0.2", ns=ns_a, check=False, timeout=5)
            if reply.returncode not in (0, 1):
                raise RuntimeError("wireguard control failed to start ping")
            return {"delivered": reply.returncode == 0, "ping": reply.stdout,
                    "handshakes": [CMD("wg", "show", "wgtest", "latest-handshakes", ns=n).stdout for n in (ns_a, ns_b)]}
        if case == "quic-match":
            binary, serve, probe, marker = H3, ["serve", remote, port, cert, key], ["probe", remote, port, ca, "2500"], "ready"
        else:
            binary, marker = PY, "READY"
            common = [case, remote, port, "--cert", cert, "--key", key, "--ca", ca]
            serve = [str(HERE / "control.py"), "serve", *common]
            probe = [str(HERE / "control.py"), "probe", *common]
        log = work / "control-server.log"
        proc = wss.launch(stack, ns_b, log, binary, *serve)
        ready_log(log, marker, proc)
        row["t0_ns"] = time.monotonic_ns()
        result = CMD(binary, *probe, ns=ns_a, check=False, timeout=6)
        payload = json.loads(result.stdout)
        if case == "quic-match":
            if result.returncode not in (0, 1):
                raise RuntimeError("HTTP/3 helper failed")
            payload["delivered"] = payload["ok"]
        else:
            result.check_returncode()
        return payload


def overlay(names, work, folder, keys, noise, secret, row):
    ns_a, ns_b = names[:2]
    nonce, proto = row["pair"], row["protocol"]
    app = {"delivered": False, "stage": "responder", "nonce": nonce, "tunnels": [[], []], "routes": [],
           "observed_stages": [], "handshake_visibility": "endpoint CLI observes an admitted peer; a pre-peer handshake and overlay admission failure are not independently attributable"}
    def failure(stage):
        app.update(stage=stage, failure_ns=time.monotonic_ns())
        return app
    with ExitStack() as stack:
        def spawn(idx):
            if proto == "wss":
                config = wss.config(work, idx, "direct", secret, keys, noise, idx, host=HOST)
            else:
                config = lab.node_config(work, idx, proto, secret)
                if proto == "awg":
                    config.write_text('amneziawg_protocol_imitation = "none"\n' + config.read_text())
            return wss.launch(stack, names[idx], work / f"peer-{idx}.log", CORE, "--config-file", str(config),
                              "--state-dir", str(work / f"state-{idx}"), "--rpc-portal", lab.RPC)
        server = spawn(1)
        if not lab.wait_for(lambda: lab.port_listens(ns_b, proto, wss.PORT), 8, (server,)):
            raise RuntimeError("overlay responder did not listen")
        app["observed_stages"].append("responder-listening")
        row["t0_ns"] = time.monotonic_ns()
        client = spawn(0)
        app["stage"] = "peer-discovery"
        def peers():
            app["tunnels"] = [lab.active_tunnels(n, CLI) for n in (ns_a, ns_b)]
            return all(app["tunnels"])
        if not lab.wait_for(peers, 5, (client, server)):
            return failure("peer-not-established")
        app["observed_stages"].append("peers-observed-both")
        if [[t["tunnel_type"] for t in role] for role in app["tunnels"]] != [[proto], [proto]]:
            return failure("unexpected-transport")
        app["routes"] = [CMD("ip", "-n", name, "-4", "route", "get", lab.INNER[1-index]).stdout.strip()
                         for index, name in enumerate((ns_a, ns_b))]
        if any(f"dev {lab.TUN} " not in route+" " for route in app["routes"]):
            return failure("route")
        app["observed_stages"].append("tun-routes-both")
        app["stage"] = "tun-payload"
        out = work / "rx-server.log"
        child = (PY, lab.__file__)
        receiver = wss.launch(stack, ns_b, out, *child, "--exchange", "server", "--nonce", nonce)
        ready_log(out, "READY", receiver)
        reply = CMD(*child, "--exchange", "client", "--nonce", nonce, ns=ns_a, timeout=16, check=False)
        try:
            receiver.wait(9)
        except subprocess.TimeoutExpired:
            lab.stop(receiver)
        for label, side, raw in (("a_to_b", "server", out.read_text().splitlines()[-1]),
                                 ("b_to_a", "client", reply.stdout.strip())):
            if raw.startswith("{"):
                receipt = json.loads(raw)
                write_json(folder / f"rx-{side}.json", receipt)
                app[label] = receipt
        if reply.returncode == receiver.returncode == 0 and "a_to_b" in app and "b_to_a" in app:
            last = max(app[k]["last_byte_monotonic_ns"] for k in ("a_to_b", "b_to_a"))
            app["delivered"] = last <= row["t0_ns"] + 4_000_000_000
            app["observed_stages"].append("receiver-receipts-both")
            if not app["delivered"]:
                app.update(stage="late-delivery", failure_ns=row["t0_ns"] + 4_000_000_000)
            else:
                app["stage"] = "delivered"
        else:
            return failure("tun-receiver-incomplete")
        return app


def measure(row, config, keys, noise, secret):
    row = dict(row)
    folder = OUT / "trials" / row["id"]
    folder.mkdir(parents=True, exist_ok=False)
    rules = HERE / f"{row['protocol']}-{row['arm']}.rules"
    case = row["case"]
    tcp = case.startswith(("http-", "tls-")) or (case == "overlay" and row["protocol"] == "wss")
    row.update(policy_sha256=digest(rules), server_ip=lab.OUTER[1], server_port=wss.PORT,
               client_ip=lab.OUTER[0], l4="TCP" if tcp else "UDP")
    if case == "overlay":
        if row["protocol"] == "wss":
            row["profile"] = {"sni": HOST, "path": wss.PATH, "strict_tls": True,
                              "ca_sha256": digest(keys[0]), "leaf_sha256": digest(keys[1]),
                              "peer_pubkey_sha256": hashlib.sha256(noise[1].encode("ascii")).hexdigest()}
        elif row["protocol"] == "awg":
            row["profile"] = {"initiator_imitation": "none", "responder_imitation": "none",
                              "source": "GSD016 ipv4-easytier-pair-plain", "mtu": 1280}
        else:
            row["profile"] = {"uri": f"quic://{lab.OUTER[1]}:{wss.PORT}", "mtu": 1280}
    with topology() as names, tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        for index, ns in enumerate(names[:2]):
            route = CMD("ip", "-n", ns, "-j", "route", "get", lab.OUTER[1-index]).stdout
            write_json(folder / f"underlay-{index}.json", json.loads(route))
            if shutil.which("ethtool"):
                features = CMD("ethtool", "-k", lab.UPLINK, ns=ns)
                (folder / f"offloads-{index}.txt").write_text(features.stdout)
        with ips(names[2], folder, config, rules):
            with lab.capture(names[:2], folder / "wire", snaplen=0, expression=(row["l4"].lower(), "port", "443")):
                write_json(folder / "queue-before.json", queue(names[2]))
                row["start"] = clock()
                if case == "overlay":
                    result = overlay(names, work, folder, keys, noise, secret, row)
                else:
                    endpoint_case = "dns-pass" if case == "udp-pass" and row["protocol"] == "quic" else case
                    result = controls(endpoint_case, names, work, keys, row)
                row["end"] = clock()
                row["application"] = result
                write_json(folder / "endpoint.json", result)
                write_json(folder / "queue-after.json", queue(names[2]))
        for side, label in (("a", "left"), ("b", "right")):
            for ext in ("pcap", "tcpdump.log"):
                (folder / f"wire-{side}.{ext}").rename(folder / f"{label}.{ext}")
    write_json(folder / "row.json", row)


def main():
    if os.geteuid() != 0 or sorted(p.name for p in Path("/sys/class/net").iterdir()) != ["lo"]:
        raise RuntimeError("requires root inside the no-NIC lab guest")
    os.umask(0o077)
    inputs = json.loads((HERE / "inputs.json").read_text())
    rows = json.loads((HERE / "schedule.json").read_text())
    for name, value in inputs["staged_sha256"].items():
        if digest(HERE / name) != value:
            raise RuntimeError(f"staged SHA mismatch: {name}")
    for source in [HERE / "schedule.json", HERE / "inputs.json", *HERE.glob("*.rules")]:
        shutil.copyfile(source, OUT / source.name)
    build = CMD("suricata", "--build-info").stdout
    if not re.search(r"\bSuricata version 8\.0\.8\b", build, re.I) or "NFQ" not in build:
        raise RuntimeError("requires Suricata 8.0.8 built with NFQ")
    (OUT / "build-info.txt").write_text(build)
    parsers = CMD("suricata", "--list-app-layer-protos", "--set", "app-layer.protocols.quic.enabled=yes").stdout
    (OUT / "parsers.txt").write_text(parsers)
    cfg = OUT / "suricata.yaml"
    suri_config(cfg)
    engine = {"version": "8.0.8", "binary_sha256": digest(Path(shutil.which("suricata"))),
              "config_sha256": digest(cfg), "stock_config_sha256": digest(Path("/etc/suricata/suricata.yaml"))}
    with tempfile.TemporaryDirectory(prefix="dpi-identities-") as temp:
        identity = Path(temp)
        keys = certs(identity)
        noise = wss.noise_key(identity)
        secret = secrets.token_hex(16)
        engine["test_ca_sha256"] = digest(keys[0])
        engine["test_leaf_sha256"] = digest(keys[1])
        for row in rows:
            with open("/dev/ttyAMA0", "w") as console:
                print("DPI0 trial", row["id"], flush=True, file=console)
            measure(row, cfg, keys, noise, secret)
    # lab.log belongs to the guest shell; it is closed by the outer runner after this process.
    manifest = {"schema": 1, "inputs": inputs, "schedule": rows, "engine": engine,
                "sha256": {str(p.relative_to(OUT)): digest(p) for p in sorted(OUT.rglob("*"))
                           if p.is_file()}}
    write_json(OUT / "manifest.json", manifest)


if __name__ == "__main__":
    main()
