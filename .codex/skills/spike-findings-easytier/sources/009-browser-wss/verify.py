"""Offline audit of the two groups of paired WSS lab observations."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def verify_native(rows, count, backend):
    require(sorted(r["trial"] for r in rows) == list(range(count)), "missing or duplicate TUN transfers")
    for row in rows:
        trial = row["trial"]
        require(row["tunnels"] == [["wss"], [backend]], f"unexpected tunnel in trial {trial}")
        # The transfer helper returns the server's receive log first, then the client's.
        for sender in ("client", "server"):
            data = hashlib.shake_256(f"dpi-baseline/dpi9/{trial}/{sender}".encode()).digest(262144)
            received = row[sender]
            require(received["bytes"] == len(data) and received["sha256"] == hashlib.sha256(data).hexdigest(),
                    f"bad {sender} payload in trial {trial}")


def compare(groups, train):
    test = groups["test"]
    selected = set(train["easytier"]) - set(train["browser"])
    result = {}
    for kind, label in (("easytier", "true"), ("browser", "false")):
        values = test[kind]
        hits = sum(value in selected for value in values)
        result[label + "_positives"] = hits
        result[label + "_total"] = len(values)
        result[label + "_positive_rate"] = hits / len(values)
    if "matched" in groups:
        control = groups["matched"]["browser"]
        result["fixed_echo_false_positives"] = sum(value in selected for value in control)
        result["fixed_echo_total"] = len(control)
    return result


def audit(root, role="main"):
    evidence = root / "evidence"
    manifest = json.loads((evidence / "manifest.json").read_text())
    browsers = json.loads((root / "browsers.json").read_text())
    trials, count = manifest["trials"], manifest["browser_sessions_per_group"]
    require(trials > 0 and count > 0, "empty experiment")
    require(manifest["hostname"] == "dpi-edge.localhost" and manifest["port"] == 4433, "wrong ingress")
    provenance = Path(__file__).resolve().parent.parent / "003-metadata-shaping/evidence/comparison.json"
    build = json.loads(provenance.read_text())["builds"][role]
    require(all(manifest[key] == build[key + "_sha256"] for key in ("core", "cli")), "unexpected EasyTier build")
    backend = manifest.get("backend", "ws")
    require(backend == ("ws" if role == "main" else "wss"), "unexpected backend")
    require(set(browsers) in ({"train", "test"}, {"train", "test", "matched"})
            and browsers["train"]["sha256"] != browsers["test"]["sha256"],
            "two distinct Chromium binaries required")
    if "matched" in browsers:
        require(browsers["matched"] == browsers["test"], "control must use the held-out browser")
    for group, browser in browsers.items():
        require(browser["sessions"] == count and (evidence / f"done-{group}").is_file()
                and not (evidence / f"error-{group}").exists(), f"incomplete browser run {group}")
    verify_native(read_rows(evidence / "native.jsonl"), 2 * trials, backend)
    rows = read_rows(evidence / "sessions.jsonl")
    expected = {("browser", group, i) for group in browsers for i in range(count)}
    expected.update(("easytier", "train" if i < trials else "test", i) for i in range(2 * trials))
    metrics = {name: {group: defaultdict(list) for group in browsers} for name in ("hello", "after_upgrade")}
    for row in rows:
        kind = row["kind"]
        if kind == "browser":
            group, index = row["group"], row["index"]
            size = 48 if group == "matched" else 16 + ((index * 137 + (41 if group == "test" else 0)) % 2048)
            require(row["echo_bytes"] == size, f"bad echo {group}/{index}")
        else:
            index = int(row["trial"])
            group = "train" if index < trials else "test"
        key = (kind, group, index)
        require(key in expected, f"unexpected or duplicate trace {key}")
        expected.remove(key)
        require(row["tls"] == "TLSv1.3" and row["resumed"] is False and row["upgraded"] is True,
                f"incomplete TLS/WS handshake {key}")
        hello = row["hello"]
        require(hello["sni"] == [manifest["hostname"]] and "TLS1.3" in hello["offered_versions"],
                f"unexpected ClientHello {key}")
        first = row["records"][0]
        require(first[:2] == ["c", 22], f"missing handshake {key}")
        after = row["after_upgrade"]
        require(after and after[0][0] == "s" and any(d == "c" for d, size in after),
                f"missing post-upgrade record {key}")
        records = [[d, size] for d, typ, size in row["records"] if typ == 23]
        require(any(records[i:i + len(after)] == after for i in range(len(records))), f"misaligned trace {key}")
        metrics["hello"][group][kind].append((first[2], tuple(hello["offered_alpn"]), tuple(hello["offered_versions"])))
        metrics["after_upgrade"][group][kind].append(next(size for d, size in after if d == "c"))
    require(not expected, f"missing {len(expected)} traces")
    files = [root / "browsers.json", evidence / "manifest.json", evidence / "native.jsonl", evidence / "sessions.jsonl"]
    native = [row for row in rows if row["kind"] == "easytier"]
    native_hellos = [json.dumps(row["hello"], sort_keys=True) for row in native]
    report = {"trace_count": len(rows), "tun_transfers": 2 * trials, "echoes": len(browsers) * count,
              "native_hello_profiles": [json.loads(profile) for profile in sorted(set(native_hellos))],
              "native_hello_lengths": Counter(row["records"][0][2] for row in native),
              "native_first_client_lengths_after_upgrade": Counter(
                  size for group in ("train", "test") for size in metrics["after_upgrade"][group]["easytier"]
              ),
              "held_out": {key: compare(groups, groups["train"]) for key, groups in metrics.items()},
              "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}}
    return report, metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("variant", type=Path, nargs="?")
    args = parser.parse_args()
    baseline, reference = audit(args.baseline)
    result = {"baseline": baseline}
    if args.variant:
        variant, metrics = audit(args.variant, "privacy")
        first = json.loads((args.baseline / "browsers.json").read_text())
        second = json.loads((args.variant / "browsers.json").read_text())
        require(all(first[key] == second[key] for key in ("train", "test")), "browser cohorts differ")
        require("matched" in second, "missing fixed-size control")
        result["variant"] = variant
        result["baseline_rule_on_variant"] = {
            key: compare(groups, reference[key]["train"]) for key, groups in metrics.items()
        }
    print(json.dumps(result, indent=2, sort_keys=True))
