"""Run with the staged GSD 013 guest modules in the isolated VM."""

from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import uuid

import run_lab as matrix
from run_lab import lab, wss


CASES = ("authorized", "untrusted-ca", "wrong-peer-key", "wrong-secret")
REJECTION_REASONS = {
    "untrusted-ca": ("unknownissuer", "unknown issuer", "unknownca", "unknown ca"),
    "wrong-peer-key": ("pinned remote static pubkey mismatch",),
    "wrong-secret": ("authentication failed: invalid network secret proof",),
}
NO_CONNECTION = {
    errno.EAGAIN, errno.ECONNABORTED, errno.ECONNREFUSED, errno.ECONNRESET,
    errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT,
}


def routed_tunnel_counts(names, cli):
    counts = []
    for namespace in names:
        # An RPC error, invalid JSON, or unexpected output is a failed control.
        reply = lab.command(cli, "-p", lab.RPC, "-v", "peer", "list", ns=namespace, check=True)
        rows = json.loads(reply.stdout)
        if not isinstance(rows, list) or any(not isinstance(row, dict) or "route" not in row for row in rows):
            raise RuntimeError("unexpected peer list output")
        counts.append(sum(
            1 for row in rows for conn in (row.get("peer") or {}).get("conns", [])
            if conn.get("tunnel") and not conn.get("is_closed", False)
        ))
    return counts


def tun_ready(namespace, address):
    result = lab.command("ip", "-n", namespace, "-4", "addr", "show", "dev", lab.TUN, check=False)
    return result.returncode == 0 and f"inet {address}/" in result.stdout


def connect_probe():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.bind((lab.INNER[0], 0))
        try:
            connection.connect((lab.INNER[1], lab.APP_PORT))
        except TimeoutError:
            return "not-connected"
        except OSError as error:
            if error.errno in NO_CONNECTION:
                return "not-connected"
            raise
    return "connected"


def reason_flags(directory):
    flags = {}
    for side, index in (("client", 0), ("server", 1)):
        text = (directory / f"peer-{index}.log").read_text(errors="replace").lower()
        flags[side] = [reason for reason, markers in REJECTION_REASONS.items() if any(item in text for item in markers)]
    return flags


def observe(case, output):
    core, cli = (str(Path(name).resolve()) for name in ("candidate-core", "candidate-cli"))
    expected = case == "authorized"
    with matrix.topology() as (names, _), tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        directory = Path(temp)
        certs = wss.pki(directory)
        keys = wss.noise_key(directory)
        secret = uuid.uuid4().hex
        matrix.start_dns(stack, names, directory, matrix.ADDRESSES)
        server = matrix.start_node(stack, names, directory, 1, core, certs, keys, secret)
        if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", matrix.PORT)
                            and tun_ready(names[1], lab.INNER[1]), 8, (server,)):
            raise RuntimeError("control listener or responder TUN not ready")
        size = lab.SIZE
        bodies, hashes = matrix.make_bodies(directory, 14, "short", size)
        receiver_log = directory / "receiver.log"
        receiver = wss.launch(stack, names[1], receiver_log, *matrix.transfer_command("server", bodies, size))
        if not lab.wait_for(lambda: receiver_log.read_text().startswith("READY\n"), 4, (server, receiver)):
            raise RuntimeError("control payload receiver not ready")
        if case == "untrusted-ca":
            other = directory / "other-ca"
            other.mkdir()
            certs = (wss.pki(other)[0], *certs[1:])
        if case == "wrong-peer-key":
            keys = wss.noise_key(directory)
        if case == "wrong-secret":
            secret = uuid.uuid4().hex
        # Preserve the complete hello records without queuing the synthetic bulk transfer.
        with lab.capture(names, output / case, snaplen=4096, expression=(matrix.CAPTURE_FILTER,)):
            client = matrix.start_node(stack, names, directory, 0, core, certs, keys, secret)
            rpc_port = int(lab.RPC.rsplit(":", 1)[1])
            if not lab.wait_for(lambda: tun_ready(names[0], lab.INNER[0])
                                and all(lab.port_listens(ns, "wss", rpc_port) for ns in names),
                                8, (server, client, receiver)):
                raise RuntimeError("control RPC listener or initiator TUN not ready")
            samples = []

            def poll():
                counts = routed_tunnel_counts(names, cli)
                samples.append(counts)
                return counts == [1, 1] if expected else any(counts)

            lab.wait_for(poll, 6, (server, client, receiver))
            admitted = [1, 1] in samples
            delivery = {"status": "not-attempted"}
            if expected and admitted:
                routes = [lab.command("ip", "-n", ns, "-4", "route", "get", lab.INNER[1 - side]).stdout
                          for side, ns in enumerate(names)]
                if any(f" dev {lab.TUN} " not in route or f" src {lab.INNER[side]} " not in route
                       for side, route in enumerate(routes)):
                    raise RuntimeError("positive control did not use both TUN interfaces")
                transfer = matrix.transfer_command("client", bodies, size)
                reply = lab.command(*transfer[:-1], "3", ns=names[0], timeout=6)
                if receiver.wait(8):
                    raise RuntimeError("positive payload receiver failed")
                forward = json.loads(receiver_log.read_text().splitlines()[-1])
                reverse = json.loads(reply.stdout)
                if (forward["bytes"], reverse["bytes"]) != (size, size) or (
                    forward["sha256"], reverse["sha256"]
                ) != (hashes["client"], hashes["server"]):
                    raise RuntimeError("positive control payload did not match")
                delivery = {"status": "verified", "a_to_b": forward, "b_to_a": reverse}
            elif not expected:
                if receiver.poll() is not None:
                    raise RuntimeError("negative control receiver exited before client probe")
                reply = lab.command(sys.executable, str(Path(__file__).resolve()), "--probe-connect",
                                    ns=names[0], timeout=5)
                status = json.loads(reply.stdout)
                if status not in ("connected", "not-connected"):
                    raise RuntimeError("unexpected application probe result")
                delivery = {"status": status}
            counts = routed_tunnel_counts(names, cli)
            samples.append(counts)
            flags = reason_flags(directory)
        attempts = [matrix.syn_attempts(output / f"{case}-{side}.pcap") for side in ("a", "b")]
        return {
            "counts": counts, "admitted": admitted, "attempted_ips": attempts,
            "rpc_samples": len(samples), "max_routed_tunnels": [max(side) for side in zip(*samples, strict=True)],
            "rejection_flags": flags, "delivery": delivery,
        }


def control_passed(case, row):
    authorized = case == "authorized"
    expected_counts = [int(authorized)] * 2
    expected_delivery = "verified" if authorized else "not-connected"
    return (row["counts"] == row["max_routed_tunnels"] == expected_counts
            and row["admitted"] is authorized and all(row["attempted_ips"])
            and row["delivery"]["status"] == expected_delivery)


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe-connect"]:
        print(json.dumps(connect_probe()))
        sys.exit(0)
    os.environ.setdefault("RUST_LOG", "warn")
    target = Path("evidence/admission")
    target.mkdir()
    result = {case: observe(case, target) for case in CASES}
    (target / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    sys.exit(any(not control_passed(case, row) for case, row in result.items()))
