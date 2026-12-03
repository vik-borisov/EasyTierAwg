#!/usr/bin/env python3
"""Compare two WSS endpoints within an isolated Linux testbed."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab


HOST = "dpi-edge.test"
WRONG_HOST = "wrong-edge.test"
PORT = 4433
BACKEND_PORT = 31123
PATH = "/peer"
MODES = ("direct", "edge")
CONDITIONS = ("open", "udp-blocked", "udp-blocked-loss")
WEB_SHA = "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
WS_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def pki(directory):
    ca, ca_key, cert, key, csr, ext, openssl_config = (
        directory / item for item in ("ca.pem", "ca.key", "leaf.pem", "leaf.key", "leaf.csr", "leaf.ext", "openssl.cnf")
    )
    openssl_config.write_text("[req]\ndistinguished_name = dn\n[dn]\n")
    lab.command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-config", str(openssl_config), "-subj", "/CN=DPI-1 test CA", "-addext",
                "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", str(ca), "-keyout", str(ca_key), timeout=12)
    lab.command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", str(openssl_config),
                "-subj", f"/CN={HOST}", "-keyout", str(key), "-out", str(csr), timeout=12)
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                   f"subjectAltName=DNS:{HOST}\n")
    lab.command("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(cert), "-days", "1", "-extfile", str(ext))
    lab.command("openssl", "verify", "-CAfile", str(ca), "-verify_hostname", HOST, str(cert))
    return ca, cert, key


def noise_key(directory):
    file = directory / "noise-test.key"
    lab.command("openssl", "genpkey", "-algorithm", "X25519", "-out", str(file))
    args = ["openssl", "pkey", "-in", str(file), "-outform", "DER"]
    private = subprocess.check_output(args, timeout=5)[-32:]
    public = subprocess.check_output([*args, "-pubout"], timeout=5)[-32:]
    return tuple(base64.b64encode(key).decode("ascii") for key in (private, public))


@contextmanager
def topology(condition):
    blocked = condition != "open"
    with lab.isolated_link(blocked) as names:
        etc = Path("/etc/netns") / names[0]
        etc.mkdir(parents=True, exist_ok=False)
        try:
            (etc / "hosts").write_text(f"127.0.0.1 localhost\n{lab.OUTER[1]} {HOST} {WRONG_HOST}\n")
            ip = lab.command("getent", "ahostsv4", HOST, ns=names[0]).stdout.split()[0]
            if ip != lab.OUTER[1]:
                raise RuntimeError(f"lab hostname resolved to {ip}")
            if blocked:
                for index, name in enumerate(names):
                    before = lab.dropped_udp(name)
                    lab.command(sys.executable, __file__, "--probe-udp", lab.OUTER[1 - index], ns=name)
                    if lab.dropped_udp(name) <= before:
                        raise RuntimeError("IPv4 UDP test datagram bypassed the drop rule")
            if condition.endswith("-loss"):
                for name in names:
                    lab.command("tc", "qdisc", "replace", "dev", lab.UPLINK,
                                "root", "netem", "delay", "20ms", "loss", "random", "1%", ns=name)
            yield names
        finally:
            (etc / "hosts").unlink(missing_ok=True)
            etc.rmdir()


def config(directory, side, mode, secret, certificates, noise, serial, *, host=HOST, trust=True):
    ca, cert, key = certificates
    noise_private, noise_public = noise
    front = f"wss://{lab.OUTER[1]}:{PORT}{PATH}"
    back = f"ws://127.0.0.1:{BACKEND_PORT}{PATH}"
    instance = f"dpi1-node-{side}-{serial}"
    listener = json.dumps([front if mode == "direct" else back]) if side == 1 else "[]"
    cfg = f'''instance_name = "{instance}"
ipv4 = "{lab.INNER[side]}/24"
listeners = {listener}
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "dpi1-wss-lab"
network_secret = "{secret}"

[flags]
dev_name = "{lab.TUN}"
no_tun = false
mtu = 1280
enable_encryption = true
enable_ipv6 = false
disable_p2p = true
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true

[secure_mode]
enabled = true
'''
    if side == 1:
        cfg += f'local_private_key = "{noise_private}"\n'
        if mode == "direct":
            cfg += f'\n[transport_tls]\ncertificate = "{cert}"\nprivate_key = "{key}"\n'
    else:
        if trust:
            cfg += f'\n[transport_tls]\nca_certificate = "{ca}"\n'
        cfg += (f'\n[[peer]]\nuri = "wss://{host}:{PORT}{PATH}#easytier-tls=verify"\n'
                f'peer_public_key = "{noise_public}"\n')
    path = directory / f"{instance}.toml"
    path.write_text(cfg)
    return path


def launch(stack, ns, log, *args):
    process = lab.start(ns, log, *args)
    stack.callback(lab.stop, process)
    return process


def start_peer(stack, opts, names, directory, side, mode, secret, certificate, noise, serial, **kwargs):
    path = config(directory, side, mode, secret, certificate, noise, serial, **kwargs)
    return launch(stack, names[side], directory / f"node-{side}-{serial}.log", opts.core,
                  "--config-file", str(path), "--state-dir", str(path.with_suffix(".state")), "--rpc-portal", lab.RPC)


def start_responder(stack, opts, names, directory, mode, secret, certificate, noise):
    server = start_peer(stack, opts, names, directory, 1, mode, secret, certificate, noise, "server")
    listener = PORT if mode == "direct" else BACKEND_PORT
    if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", listener), 8, (server,)):
        raise RuntimeError("EasyTier responder did not listen")
    if mode == "edge":
        _, cert, key = certificate
        edge = launch(stack, names[1], directory / "edge.log", opts.edge,
                      "--listen", f"{lab.OUTER[1]}:{PORT}", "--cert", str(cert), "--key", str(key),
                      "--backend", f"http://127.0.0.1:{BACKEND_PORT}", "--tunnel-path", PATH)
        if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", PORT), 8, (edge, server)):
            raise RuntimeError("HTTPS edge did not listen")
        sockets = lab.command("ss", "-Hltn", ns=names[1]).stdout
        bound = [line.split()[3] for line in sockets.splitlines() if f":{BACKEND_PORT} " in line]
        if len(bound) != 1 or bound[0] not in (f"127.0.0.1:{BACKEND_PORT}", f"127.0.0.1%lo:{BACKEND_PORT}"):
            raise RuntimeError(f"backend not restricted to loopback: {bound}")
    return server


def trace(names, output):
    return lab.capture(names, output, snaplen=0, limit=96, expression=("tcp", "port", str(PORT)))


def transfer(stack, names, directory, nonce):
    routes = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - index]).stdout.strip()
              for index, name in enumerate(names)]
    if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in routes):
        raise RuntimeError(f"expected TUN routes: {routes}")
    payload_log = directory / "payload.log"
    child = (sys.executable, lab.__file__)
    receiver = launch(stack, names[1], payload_log, *child, "--exchange", "server", "--nonce", nonce)
    if not lab.wait_for(lambda: payload_log.read_text().startswith("READY\n"), 4, (receiver,)):
        raise RuntimeError("TUN payload receiver did not listen")
    result = lab.command(*child, "--exchange", "client", "--nonce", nonce, ns=names[0], timeout=15)
    if receiver.wait(8):
        raise RuntimeError("TUN payload receiver exited with an error")
    return routes, json.loads(payload_log.read_text().splitlines()[-1]), json.loads(result.stdout)


def logs(directory):
    return {path.name: [line for line in path.read_text(errors="replace").splitlines()
                        if "private_key" not in line and "network_secret" not in line][-18:]
            for path in directory.glob("*.log")}


def run_trial(opts, names, mode, condition, trial, certificate, noise):
    key = f"{mode}-{condition}"
    row = {"mode": mode, "condition": condition, "trial": trial, "utc": datetime.now(timezone.utc).isoformat()}
    start_link = [lab.uplink_tx_bytes(ns) for ns in names]
    with tempfile.TemporaryDirectory(prefix="dpi1-pair-") as temp:
        directory = Path(temp)
        secret = uuid.uuid4().hex
        try:
            with ExitStack() as stack:
                if trial == 1:
                    stack.enter_context(trace(names, opts.output / key))
                row["stage"] = "listener"
                server = start_responder(stack, opts, names, directory, mode, secret, certificate, noise)
                started = time.monotonic_ns()
                client = start_peer(stack, opts, names, directory, 0, mode, secret, certificate, noise, "client")
                row["stage"] = "overlay-admission"
                left = lab.wait_for(lambda: lab.active_tunnels(names[0], opts.cli), 12, (server, client))
                right = lab.wait_for(lambda: lab.active_tunnels(names[1], opts.cli), 5, (server, client))
                kinds = [[link["tunnel_type"] for link in links] for links in (left or [], right or [])]
                if kinds != [["wss"], ["wss" if mode == "direct" else "ws"]]:
                    raise RuntimeError(f"unexpected tunnel kinds: {kinds}")
                row["tunnels"] = [left, right]
                row["stage"] = "tun-payload-sha256"
                nonce = f"dpi1/{opts.seed}/{mode}/{condition}/{trial}"
                row["routes"], row["a_to_b"], row["b_to_a"] = transfer(stack, names, directory, nonce)
                row["first_useful_ms"] = (row["a_to_b"]["first_byte_monotonic_ns"] - started) / 1e6
                interval = row["b_to_a"]["last_byte_monotonic_ns"] - row["a_to_b"]["first_byte_monotonic_ns"]
                row["goodput_mbit_s"] = 16_000 * lab.SIZE / interval
                row["link_tx_bytes"] = [lab.uplink_tx_bytes(ns) - previous
                                        for ns, previous in zip(names, start_link, strict=True)]
            row["ok"] = True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            row.update(ok=False, error=str(error), logs=logs(directory))
        return row


def run_arm(opts, mode, condition, certificate, noise):
    key = f"{mode}-{condition}"
    with topology(condition) as names, (opts.output / f"{key}.jsonl").open("x") as output:
        failures = 0
        for trial in range(1, opts.trials + 1):
            row = run_trial(opts, names, mode, condition, trial, certificate, noise)
            print(json.dumps(row, sort_keys=True), file=output, flush=True)
            print(f"DPI0 dpi1 {key} {trial}/{opts.trials} ok={row['ok']} stage={row['stage']}", flush=True)
            failures += not row["ok"]
            if trial == 3 and failures == 3:
                break
        if condition.endswith("-loss"):
            result = [lab.command("tc", "-s", "qdisc", "show", "dev", lab.UPLINK, ns=ns).stdout
                      for ns in names]
            (opts.output / f"{key}-netem.json").write_text(json.dumps(result, indent=2) + "\n")


def web_probe(path, ca, upgrade):
    config = ssl.create_default_context(cafile=ca)
    config.set_alpn_protocols(["http/1.1"])
    request = f"GET {path} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"
    if upgrade:
        request += ("Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                    f"Sec-WebSocket-Key: {WS_KEY}\r\nOrigin: https://{HOST}:{PORT}\r\n")
    else:
        request += "Connection: close\r\n"
    with socket.create_connection((HOST, PORT), timeout=5) as raw, config.wrap_socket(raw, server_hostname=HOST) as tls:
        tls.sendall((request + "\r\n").encode("ascii"))
        response = http.client.HTTPResponse(tls)
        try:
            response.begin()
            body = b"" if response.status == 101 else response.read(lab.SIZE + 1)
            result = {"status": response.status, "tls_version": tls.version(), "alpn": tls.selected_alpn_protocol(),
                      "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                      "websocket_accept": response.getheader("Sec-WebSocket-Accept")}
        finally:
            response.close()
    print(json.dumps(result, sort_keys=True))


def controls(opts, certificate, noise):
    ca = certificate[0]
    output = opts.output / "controls.json"
    result = {}
    with topology("udp-blocked") as names, tempfile.TemporaryDirectory(prefix="dpi1-controls-") as temp:
        directory = Path(temp)
        secret = uuid.uuid4().hex
        with ExitStack() as stack:
            server = start_responder(stack, opts, names, directory, "edge", secret, certificate, noise)
            for label, path, upgrade, expected in (("website", "/", False, 200), ("path-no-upgrade", PATH, False, 404),
                                                   ("unknown-path", "/absent", True, 404), ("websocket-upgrade", PATH, True, 101)):
                with trace(names, opts.output / f"control-{label}"):
                    process = lab.command(sys.executable, __file__, "--web-path", path, "--ca", str(ca),
                                          *(('--upgrade',) if upgrade else ()), ns=names[0], timeout=9)
                record = json.loads(process.stdout)
                record["ok"] = (record["status"] == expected and record["tls_version"] == "TLSv1.3"
                                and record["alpn"] == "http/1.1")
                if label == "website":
                    record["ok"] &= record["bytes"] == lab.SIZE and record["sha256"] == WEB_SHA
                if expected == 101:
                    record["ok"] &= record["websocket_accept"] == WS_ACCEPT
                result[label] = record

            for case, host, trust, correct_secret in (("wrong-hostname", WRONG_HOST, True, True),
                                                      ("unknown-ca", HOST, False, True),
                                                      ("wrong-overlay-secret", HOST, True, False),
                                                      ("authorized", HOST, True, True)):
                with ExitStack() as trial:
                    trial.enter_context(trace(names, opts.output / f"control-{case}"))
                    process = start_peer(trial, opts, names, directory, 0, "edge",
                                         secret if correct_secret else uuid.uuid4().hex, certificate, noise,
                                         case, host=host, trust=trust)
                    admitted = lab.wait_for(lambda: lab.active_tunnels(names[0], opts.cli), 6, (server, process)) or []
                    expected = case == "authorized"
                    observed_server = (lab.wait_for(lambda: lab.active_tunnels(names[1], opts.cli), 3, (server, process))
                                       if expected else lab.active_tunnels(names[1], opts.cli)) or []
                    item = {"client_peer_count": len(admitted), "server_peer_count": len(observed_server)}
                    item["ok"] = (len(admitted) == len(observed_server) == int(expected))
                    if expected and item["ok"]:
                        item["routes"], item["a_to_b"], item["b_to_a"] = transfer(trial, names, directory, "dpi1/authorized")
                    result[case] = item
            diagnostics = logs(directory)
            (opts.output / "control-text-logs.json").write_text(json.dumps(diagnostics, indent=2) + "\n")
            output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def summarize(opts, arms):
    result = {}
    for mode, condition in arms:
        name = f"{mode}-{condition}"
        path = opts.output / f"{name}.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        successful = [item for item in records if item["ok"]]
        cell = {"success": len(successful), "attempted": len(records)}
        for metric in ("first_useful_ms", "goodput_mbit_s"):
            values = sorted(item[metric] for item in successful)
            if values:
                cell[metric] = {"p50": statistics.median(values), "p95": values[math.ceil(0.95 * len(values)) - 1]}
        result[name] = cell
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core")
    parser.add_argument("--cli")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--blocked-seconds", type=float, default=3, help=argparse.SUPPRESS)
    parser.add_argument("--edge", default=str(Path(__file__).with_name("https-edge")))
    parser.add_argument("--probe-udp")
    parser.add_argument("--web-path")
    parser.add_argument("--ca")
    parser.add_argument("--upgrade", action="store_true")
    opts = parser.parse_args()
    if opts.probe_udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
            try:
                packet.sendto(b"dpi1-local-udp-control", (opts.probe_udp, PORT))
            except OSError as error:
                if error.errno not in (errno.EPERM, errno.EACCES):
                    raise
        return 0
    if opts.web_path:
        web_probe(opts.web_path, opts.ca, opts.upgrade)
        return 0
    if not opts.core or not opts.cli or opts.output is None or min(opts.trials, opts.workers) < 1:
        parser.error("--core, --cli, --output and positive trial/worker counts are required")
    if os.geteuid() != 0 or not Path("/dev/net/tun").is_char_device():
        parser.error("requires disposable Linux guest root with TUN and netns")
    for binary in (opts.core, opts.cli, opts.edge, "openssl", "tcpdump", "tc", "iptables", "ip", "ss", "getent"):
        if not shutil.which(binary):
            parser.error(f"missing lab executable: {binary}")
    opts.output.mkdir(exist_ok=True, parents=True)
    opts.output = opts.output.resolve()
    arms = [(mode, condition) for condition in CONDITIONS for mode in MODES]
    random.Random(opts.seed).shuffle(arms)
    manifest = {"core_sha256": lab.sha256(opts.core), "cli_sha256": lab.sha256(opts.cli), "edge_sha256": lab.sha256(opts.edge),
                "kernel": os.uname().release, "host": HOST, "outer_port": PORT, "underlay": lab.OUTER,
                "mtu": 1280, "trials": opts.trials, "workers": opts.workers, "seed": opts.seed, "arms": arms,
                "netem": {"egress_latency_ms_each_side": 20, "random_loss_pct_each_side": 1}}
    (opts.output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    errors = []
    with tempfile.TemporaryDirectory(prefix="dpi1-keys-") as temp:
        directory = Path(temp)
        certificate = pki(directory)
        noise = noise_key(directory)
        with ThreadPoolExecutor(max_workers=opts.workers) as pool:
            workers = {f"{m}-{c}": pool.submit(run_arm, opts, m, c, certificate, noise) for m, c in arms}
            workers["controls"] = pool.submit(controls, opts, certificate, noise)
            control_results = {}
            for name, worker in workers.items():
                try:
                    returned = worker.result()
                    if name == "controls":
                        control_results = returned
                except Exception as error:
                    detail = {"job": name, "error": repr(error)}
                    if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                        detail["stderr"] = error.stderr[-3000:]
                    errors.append(detail)
    result = summarize(opts, arms)
    ok = not errors and all(row["success"] == row["attempted"] == opts.trials for row in result.values())
    ok &= len(control_results) == 8 and all(row["ok"] for row in control_results.values())
    summary = {"arms": result, "controls": control_results, "errors": errors, "ok": ok}
    (opts.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"DPI0 dpi1 summary {json.dumps(summary, sort_keys=True)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
