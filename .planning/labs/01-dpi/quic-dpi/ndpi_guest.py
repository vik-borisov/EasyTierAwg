#!/usr/bin/env python3
"""Measure the fixed nDPI QUIC profile in the separate no-NIC guest."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import tempfile

import pilot_guest as pilot

HERE, OUT = pilot.HERE, pilot.OUT
CMD = pilot.CMD
ADAPTER = "/usr/local/sbin/dpi-quic-nfq"
POLICY = Path("/usr/local/share/dpi-quic-nfq/policy.json")


def snapshot(ns, queue_number, table):
    raw = CMD("cat", "/proc/net/netfilter/nfnetlink_queue", ns=ns).stdout.strip()
    rows = [line.split() for line in raw.splitlines() if int(line.split()[0]) == queue_number]
    if len(rows) != 1:
        raise RuntimeError(f"NFQUEUE {queue_number} has no unique listener")
    listing = CMD("iptables", "-t", table, "-nvxL", "FORWARD", ns=ns).stdout
    rules = [line.split() for line in listing.splitlines() if "NFQUEUE" in line]
    if len(rules) != 1:
        raise RuntimeError(f"expected one queue rule in {table} FORWARD")
    _, _, queued, _, _, qloss, uloss, *rest = rows[0]
    return {"forward_packets": int(rules[0][0]), "queued": int(queued), "queue_dropped": int(qloss),
            "user_dropped": int(uloss), "raw": raw, "iptables": listing, "queue": queue_number, "table": table}


@contextmanager
def classifier(ns, folder, config, rules, arm):
    # A queue ACCEPT continues at the next netfilter hook. Use mangle then filter so
    # UDP traverses both engines and the common HTTP marker sees its control traffic.
    CMD("iptables", "-D", "FORWARD", "-j", "NFQUEUE", "--queue-num", "0", ns=ns)
    CMD("iptables", "-t", "mangle", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-num", "0", ns=ns)
    CMD("iptables", "-A", "FORWARD", "-p", "udp", "-j", "NFQUEUE", "--queue-num", "1", ns=ns)
    with pilot.ips(ns, folder, config, rules):
        output = folder / "ndpi.jsonl"
        proc = pilot.lab.start(ns, folder / "ndpi.log", ADAPTER, "--queue", "1", "--arm", arm,
                               "--output", str(output))
        try:
            def ready():
                entries = CMD("cat", "/proc/net/netfilter/nfnetlink_queue", ns=ns).stdout.splitlines()
                return output.is_file() and any(line.split()[0] == "1" for line in entries)
            if not pilot.lab.wait_for(ready, 10, (proc,)):
                raise RuntimeError("nDPI has not opened queue 1 and its verdict log")
            yield
            if proc.poll() is not None:
                raise RuntimeError("nDPI exited during measurement")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise RuntimeError("nDPI failed to finish its verdict log")
            if proc.returncode:
                raise RuntimeError(f"nDPI exited {proc.returncode}: {folder}")


def measure(item, config, keys, noise, secret, engine):
    row = dict(item)
    folder = OUT / "trials" / row["id"]
    folder.mkdir(parents=True, exist_ok=False)
    case, arm = row["case"], row["arm"]
    rules = HERE / f"marker-only-{arm}.rules"
    if row["protocol"] != "quic" or arm not in ("off", "on"):
        raise ValueError(f"unexpected nDPI trial {item}")
    row.update(classifier="ndpi", ndpi_arm=arm, adapter_sha256=engine["ndpi"]["binary_sha256"],
               ndpi_policy_sha256=engine["ndpi"]["policy_sha256"], policy_sha256=pilot.digest(rules),
               client_ip=pilot.lab.OUTER[0], server_ip=pilot.lab.OUTER[1], server_port=pilot.wss.PORT,
               l4="TCP" if case.startswith("http-") else "UDP")
    if case == "overlay":
        row["profile"] = {"uri": f"quic://{row['server_ip']}:{row['server_port']}", "mtu": 1280}
    with pilot.topology() as names, tempfile.TemporaryDirectory() as temp:
        for index, ns in enumerate(names[:2]):
            route = CMD("ip", "-n", ns, "-j", "route", "get", pilot.lab.OUTER[1-index]).stdout
            pilot.write_json(folder / f"underlay-{index}.json", json.loads(route))
            if shutil.which("ethtool"):
                features = CMD("ethtool", "-k", pilot.lab.UPLINK, ns=ns)
                (folder / f"offloads-{index}.txt").write_text(features.stdout)
        with classifier(names[2], folder, config, rules, arm):
            with pilot.lab.capture(names[:2], folder / "wire", snaplen=0,
                                   expression=(row["l4"].lower(), "port", "443")):
                def counters(when):
                    for queue, table, filename in ((0, "mangle", "queue"), (1, "filter", "queue1")):
                        pilot.write_json(folder / f"{filename}-{when}.json", snapshot(names[2], queue, table))
                counters("before")
                row["start"] = pilot.clock()
                if case == "overlay":
                    result = pilot.overlay(names, Path(temp), folder, keys, noise, secret, row)
                else:
                    endpoint_case = "dns-pass" if case == "udp-pass" else case
                    result = pilot.controls(endpoint_case, names, Path(temp), keys, row)
                row["end"] = pilot.clock()
                row["application"] = result
                pilot.write_json(folder / "endpoint.json", result)
                counters("after")
        for side, label in (("a", "left"), ("b", "right")):
            for ext in ("pcap", "tcpdump.log"):
                (folder / f"wire-{side}.{ext}").rename(folder / f"{label}.{ext}")
    pilot.write_json(folder / "row.json", row)


def main():
    if os.geteuid() != 0 or sorted(p.name for p in Path("/sys/class/net").iterdir()) != ["lo"]:
        raise RuntimeError("requires root in the registered no-NIC lab guest")
    os.umask(0o077)
    inputs = json.loads((HERE / "inputs.json").read_text())
    rows = json.loads((HERE / "schedule.json").read_text())
    if inputs.get("classifier") != "ndpi" or not rows:
        raise ValueError("unexpected backend or empty schedule")
    for name, value in inputs["staged_sha256"].items():
        if pilot.digest(HERE / name) != value:
            raise RuntimeError(f"staged SHA mismatch: {name}")
    for source in [HERE / "schedule.json", HERE / "inputs.json", POLICY, HERE / "classifier-lock.json",
                   HERE / "ndpi-provision.json", *HERE.glob("*.rules")]:
        shutil.copyfile(source, OUT / source.name)
    build = CMD("suricata", "--build-info").stdout
    if not re.search(r"\bSuricata version 8\.0\.8\b", build, re.I) or "NFQ" not in build:
        raise RuntimeError("unexpected HTTP marker engine")
    (OUT / "build-info.txt").write_text(build)
    parsers = CMD("suricata", "--list-app-layer-protos", "--set", "app-layer.protocols.quic.enabled=yes").stdout
    (OUT / "parsers.txt").write_text(parsers)
    cfg = OUT / "suricata.yaml"
    pilot.suri_config(cfg)
    runtime_library = Path(CMD(ADAPTER, "--library").stdout.strip()).resolve(strict=True)
    (OUT / "adapter-ldd.txt").write_text(CMD("ldd", ADAPTER).stdout)
    engine = {"version": "8.0.8", "binary_sha256": pilot.digest(Path(shutil.which("suricata"))),
              "config_sha256": pilot.digest(cfg), "stock_config_sha256": pilot.digest(Path("/etc/suricata/suricata.yaml")),
              "ndpi": {"binary_sha256": pilot.digest(Path(ADAPTER)), "lib_sha256": pilot.digest(runtime_library),
                       "lib_path": str(runtime_library), "version": CMD(ADAPTER, "--version").stdout.strip(),
                       "provision_sha256": pilot.digest(HERE / "ndpi-provision.json"),
                       "classifier_lock_sha256": pilot.digest(HERE / "classifier-lock.json"),
                       "policy_sha256": pilot.digest(POLICY)}}
    registered = json.loads((HERE / "ndpi-provision.json").read_text())["guest"]
    actual = {"adapter_sha256": engine["ndpi"]["binary_sha256"], "lib_sha256": engine["ndpi"]["lib_sha256"],
              "lib_path": engine["ndpi"]["lib_path"], "engine_sha256": engine["binary_sha256"],
              "config_sha256": engine["stock_config_sha256"], "policy_sha256": engine["ndpi"]["policy_sha256"]}
    for field, measured in actual.items():
        if measured != registered[field]:
            raise RuntimeError(f"nDPI preflight provenance mismatch: {field}")
    lock = json.loads((HERE / "classifier-lock.json").read_text())
    if any(lock[k] != actual[k] for k in ("adapter_sha256", "lib_sha256", "policy_sha256")):
        raise RuntimeError("nDPI classifier differs from registered policy lock")
    with tempfile.TemporaryDirectory(prefix="dpi-identities-") as temp:
        identity = Path(temp)
        keys = pilot.certs(identity)
        noise = pilot.wss.noise_key(identity)
        secret = secrets.token_hex(16)
        engine["test_ca_sha256"] = pilot.digest(keys[0])
        engine["test_leaf_sha256"] = pilot.digest(keys[1])
        for item in rows:
            with open("/dev/ttyAMA0", "w") as console:
                print("DPI0 trial", item["id"], flush=True, file=console)
            measure(item, cfg, keys, noise, secret, engine)
    manifest = {"schema": 1, "classifier": "ndpi", "inputs": inputs, "schedule": rows, "engine": engine,
                "sha256": {str(p.relative_to(OUT)): pilot.digest(p) for p in sorted(OUT.rglob("*"))
                           if p.is_file()}}
    pilot.write_json(OUT / "manifest.json", manifest)


if __name__ == "__main__":
    main()
