#!/usr/bin/env python3
"""Use the unmodified GSD 014 clean-path trial, recording native TLS and process evidence."""

import argparse
import json
from pathlib import Path
import shutil
import sys

SEED = Path("/run/lab-seed")
sys.path.insert(0, str(SEED))
import historic_lab as fixture
import ech_material


def main():
    if "--wss-probe" in sys.argv:
        return fixture.main()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--output", type=Path, required=True)
    options, _ = parser.parse_known_args()
    evidence = options.output
    material = Path.cwd() / "native-ech-material"
    if not material.exists():
        ech_material.create(material)
    original_pki = fixture.wss.pki
    original_launch = fixture.wss.launch
    original_trial = fixture.run_trial

    def pki(directory):
        certificates = original_pki(directory)
        public = evidence / "public"
        public.mkdir()
        for path in (*certificates[:2], material / "ech-config.bin", material / "ech-config-list.bin"):
            shutil.copyfile(path, public / path.name)
        return certificates

    def run_trial(opts, root, selection, certificates, binaries, bodies, expected):
        _, trial, build, _ = selection
        peers = {}

        def launch(stack, namespace, log, *args):
            names = {"peer-0.log": "client", "peer-1.log": "server"}
            role = names.get(log.name)
            if role is None:
                return original_launch(stack, namespace, log, *args)
            env = ["env", "-u", "EASYTIER_LAB_WSS_ECH_CONFIG", "-u", "EASYTIER_WSS_ECH_SERVER_CONFIG",
                   "-u", "EASYTIER_WSS_ECH_SERVER_KEY"]
            if build == "candidate":
                if role == "client":
                    env.append(f"EASYTIER_LAB_WSS_ECH_CONFIG={material / 'ech-config-list.bin'}")
                else:
                    env.extend((f"EASYTIER_WSS_ECH_SERVER_CONFIG={material / 'ech-config.bin'}",
                                f"EASYTIER_WSS_ECH_SERVER_KEY={material / 'ech-private.bin'}"))
            process = original_launch(stack, namespace, log, *env, *args, "--console-log-level", "info")

            def record():
                # ExitStack calls this after metrics are collected and before stopping the peer.
                process_exe = Path(f"/proc/{process.pid}/exe")
                same_binary = process_exe.exists() and process_exe.samefile(binaries["core"])
                public_log = root / "tls" / f"{trial:03d}-{build}-{role}.log"
                with log.open(errors="replace") as raw, public_log.open("x") as out:
                    for line in raw:
                        if "wss_ech=" in line:
                            out.write(line)
                peers[role] = {"same_staged_binary": same_binary, "pid": process.pid,
                               "path": str(public_log.relative_to(root)), "sha256": fixture.lab.sha256(public_log)}

            stack.callback(record)
            return process

        fixture.wss.launch = launch
        try:
            row = original_trial(opts, root, selection, certificates, binaries, bodies, expected)
        finally:
            fixture.wss.launch = original_launch
        row["native_tls"] = peers
        return row

    original_preflight = fixture.preflight

    def preflight(root, certificates, binaries):
        (root / "tls").mkdir()
        hashes = {path.name: fixture.lab.sha256(path) for path in SEED.glob("*.py")}
        for filename, digest in hashes.items():
            copied = Path.cwd() / filename
            if copied.exists() and fixture.lab.sha256(copied) != digest:
                raise ValueError(f"{filename}: guest working copy changed")
        (root / "guest-scripts-sha256.json").write_text(json.dumps(hashes, sort_keys=True) + "\n")
        return original_preflight(root, certificates, binaries)

    fixture.wss.pki = pki
    fixture.preflight = preflight
    fixture.run_trial = run_trial
    return fixture.main()


if __name__ == "__main__":
    main()
