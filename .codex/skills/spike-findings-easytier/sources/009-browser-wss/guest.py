"""Guest orchestrator. Native WSS and the browser forward use one veth and TLS listener."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab
import dpi1_lab as wss

OUT = Path("evidence").resolve()
wss.HOST = "dpi-edge.localhost"


def notify(text):
    with open("/dev/ttyAMA0", "w") as serial:
        print(text, file=serial, flush=True)


def sample(opts, names, credentials, trial):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        directory = Path(tmp)
        secret = uuid.uuid4().hex
        noise = wss.noise_key(directory)
        (OUT / "current").write_text(str(trial))
        path = wss.config(directory, 1, "edge", secret, credentials, noise, "server")
        if opts.backend == "wss":
            path.write_text(path.read_text().replace("ws://127.0.0.1:", "wss://127.0.0.1:"))
        server = wss.launch(stack, names[1], directory / "server.log", opts.core, "--config-file", str(path),
                            "--state-dir", str(path.with_suffix(".state")), "--rpc-portal", lab.RPC)
        if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", wss.BACKEND_PORT), 7, (server,)):
            raise RuntimeError("WS backend not ready")
        if opts.backend == "wss":
            # Make the test CA available to clients that use the system CA file.
            os.environ["SSL_CERT_FILE"] = str(credentials[0])
            path = wss.config(directory, 0, "edge", secret, credentials, noise, "client", host=wss.HOST, trust=False)
            path.write_text(path.read_text().replace("#easytier-tls=verify", ""))
            client = wss.launch(stack, names[0], directory / "client.log", opts.core, "--config-file", str(path),
                                "--state-dir", str(path.with_suffix(".state")), "--rpc-portal", lab.RPC)
        else:
            client = wss.start_peer(stack, opts, names, directory, 0, "edge", secret, credentials, noise,
                                    "client", host=wss.HOST)
        left = lab.wait_for(lambda: lab.active_tunnels(names[0], opts.cli), 10, (server, client))
        right = lab.wait_for(lambda: lab.active_tunnels(names[1], opts.cli), 3, (server, client))
        kinds = [[t["tunnel_type"] for t in links or []] for links in (left, right)]
        if kinds != [["wss"], [opts.backend]]:
            raise RuntimeError(f"unexpected tunnels: {kinds}")
        nonce = f"dpi9/{trial}"
        _, a, b = wss.transfer(stack, names, directory, nonce)
        return {"trial": trial, "tunnels": kinds, "client": a, "server": b}


def main(trials, count, matched, backend):
    interfaces = [p.name for p in Path("/sys/class/net").iterdir() if p.name != "lo"]
    if len(interfaces) != 1:
        raise RuntimeError(f"expected only QEMU test interface and loopback, got {interfaces}")
    opts = SimpleNamespace(core=str(Path("core").resolve()), cli=str(Path("cli").resolve()), backend=backend)
    credentials = tuple(Path(name).resolve() for name in ("ca.pem", "leaf.pem", "leaf.key"))
    manifest = {"trials": trials, "browser_sessions_per_group": count,
                "core": lab.sha256(opts.core), "cli": lab.sha256(opts.cli),
                "cert": lab.sha256(credentials[1]), "hostname": wss.HOST, "port": wss.PORT, "backend": backend}
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    with wss.topology("open") as names, ExitStack() as stack:
        dev = interfaces[0]
        lab.command("ip", "link", "set", dev, "netns", names[0])
        lab.command("ip", "-n", names[0], "addr", "add", "10.0.2.15/24", "dev", dev)
        lab.command("ip", "-n", names[0], "link", "set", dev, "up")
        for ns in names:
            if lab.command("ip", "-n", ns, "route", "show", "default").stdout.strip():
                raise RuntimeError("unexpected external route")
        processes = []
        for side, args in [(1, (lab.OUTER[1], *credentials[1:], OUT, backend)), (0, ("forward",))]:
            log = OUT / f"service-{side}.log"
            worker = wss.launch(stack, names[side], log, sys.executable, "-u", "edge.py", *args)
            processes.append(worker)
            if not lab.wait_for(lambda: "READY" in log.read_text(), 6, processes):
                raise RuntimeError(log.read_text()[-1000:])
        notify("DPI9_READY")
        groups = ("train", "test", "matched") if matched else ("train", "test")
        for group in groups:
            if not lab.wait_for(lambda: (OUT / f"done-{group}").exists() or
                                (OUT / f"error-{group}").exists(), 65 + count, processes):
                raise RuntimeError(f"{group} browser timed out")
            if (OUT / f"error-{group}").exists():
                raise RuntimeError(f"{group} echo failed")
            notify(f"DPI9_DONE {group}")
        with (OUT / "native.jsonl").open("x") as out:
            for trial in range(2 * trials):
                print(json.dumps(sample(opts, names, credentials, trial)), file=out, flush=True)
        time.sleep(0.3)
    (OUT / "current").unlink(missing_ok=True)


if __name__ == "__main__":
    main(int(sys.argv[1]), int(sys.argv[2]), bool(int(sys.argv[3])), sys.argv[4])
