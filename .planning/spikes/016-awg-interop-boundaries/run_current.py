#!/usr/bin/env python3
"""Probe current EasyTier against Go and another EasyTier on isolated TUNs."""

import argparse
import json
from pathlib import Path
import platform
import secrets
import tempfile

import engine_fixture as engine


lab = engine.lab


def product_config(directory, index, interface, mode, secret):
    remote = f"[{lab.OUTER[1]}]" if engine.FAMILY == "ipv6" else lab.OUTER[1]
    uri = f"awg://{remote}:31124"
    peer = f'\n[[peer]]\nuri = "{uri}"\n' if index == 0 else ""
    listeners = [] if index == 0 else [uri]
    path = directory / f"node-{index}.toml"
    path.write_text(f'''instance_name = "awg016-current-{index}"
ipv4 = "{lab.INNER[index]}/24"
listeners = {json.dumps(listeners)}
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []
amneziawg_protocol_imitation = "{mode}"

[network_identity]
network_name = "awg016-current"
network_secret = "{secret}"

[flags]
dev_name = "{interface}"
no_tun = false
mtu = 1280
enable_encryption = true
enable_ipv6 = {str(engine.FAMILY == "ipv6").lower()}
disable_p2p = true
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
{peer}''')
    return path


def product_to_product(options, output, label, mode, state):
    with engine.isolated_link() as (names, interfaces), tempfile.TemporaryDirectory(prefix="awg016-current-") as temp:
        directory = Path(temp)
        secret = secrets.token_hex(16)
        processes = []
        try:
            with engine.capture(names, output, label):
                for index in (1, 0):
                    config = product_config(directory, index, interfaces[index], mode, secret)
                    process = lab.start(names[index], output / f"{label}-node-{index}.log", options.easytier_core,
                                        "--config-file", config, "--state-dir", directory / f"state-{index}",
                                        "--rpc-portal", lab.RPC)
                    processes.append(process)
                    lab.require(lab.wait_for(lambda: lab.overlays(options, names[index]) is not None, 10, processes),
                                "product RPC did not start")
                lab.require(lab.wait_for(lambda: all(lab.overlays(options, ns) for ns in names), 15, processes),
                            "product overlay did not connect")
                state["overlay_tunnels"] = [lab.overlays(options, ns) for ns in names]
                lab.require(state["overlay_tunnels"] == [["awg"], ["awg"]], "unexpected product transport")
                state["tuns"] = [lab.require_tun(names[index], interfaces[index], index, expected_mtu=None)
                                 for index in range(2)]
                state["delivery"] = lab.transfer(names, f"{label}-payload", options.seed, directory)
        finally:
            for process in reversed(processes):
                lab.stop(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--easytier-core", type=Path, default=Path("https-edge"))
    parser.add_argument("--easytier-cli", type=Path, default=Path("endpoint-ech"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=2026120318)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--blocked-seconds", type=float)
    args = parser.parse_args()
    for name in ("core", "cli", "easytier_core", "easytier_cli"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    lab.isolated_link, lab.capture, lab.uapi, lab.write_core_config = (
        engine.isolated_link, engine.capture, engine.uapi, engine.write_core_config)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": 1, "scope": "current-product-functional", "kernel": platform.release(),
                "architecture": platform.machine(), "seed": args.seed, "outer_mtu": 1280, "size": lab.SIZE,
                "binaries": {name: lab.sha256(getattr(args, name))
                             for name in ("core", "cli", "easytier_core", "easytier_cli")},
                "runner_sha256": lab.sha256(Path(__file__)),
                "engine_fixture_sha256": lab.sha256(Path(engine.__file__)),
                "shared_fixture_sha256": lab.sha256(Path(lab.__file__))}
    (output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    summary = {}
    for family, addresses in engine.OUTERS.items():
        engine.FAMILY, lab.OUTER, engine.PROFILE = family, addresses, "matched"
        for scenario, mode, function in (("easytier-go-plain", "none", lab.product_pair),
                                         ("easytier-go-imitation", "quic", lab.product_pair),
                                         ("easytier-pair-plain", "none", product_to_product),
                                         ("easytier-pair-imitation", "quic", product_to_product)):
            label = f"{family}-{scenario}"
            state = {"family": family, "mode": mode, "scenario": scenario}
            summary[label] = state
            directory = output / label
            directory.mkdir()
            try:
                function(args, directory, label, mode, state)
                state["status"] = "passed"
            except Exception as error:
                state["status"], state["error"] = "error", str(error)
            print(f"DPI0 awg016-current {label} {state['status']} {state.get('error', '')}", flush=True)
            (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0 if all(row["status"] == "passed" for row in summary.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
