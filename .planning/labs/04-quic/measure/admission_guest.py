#!/usr/bin/env python3
"""Run separately registered peer pin and network-secret comparisons."""

import re
import secrets
from unittest.mock import patch

import interop_guest as guest

SECRET_FAULT = re.compile(r"(?:authentication failed: invalid network secret proof|invalid network secret digest|"
                         r"foreign network secret mismatch|secret[- ]digest mismatch|network identity (?:mismatch|not match)|"
                         r"network secret(?:s)? (?:mismatch|does not match)|network name mismatch)", re.I)


def main():
    original_config = guest.peer_config
    original_measure = guest.measure
    other = secrets.token_hex(16)

    def config(path, index, authentication, keys, wrong):
        if authentication not in ("matching-secret", "wrong-secret"):
            return original_config(path, index, authentication, keys, wrong)
        if index == 0 and authentication == "wrong-secret":
            text = path.read_text()
            updated, count = re.subn(r'^network_secret = "[a-fA-F0-9]+"$', f'network_secret = "{other}"', text, flags=re.M)
            if count != 1 or text == updated:
                raise ValueError("network-secret negative control did not change precisely the client credential")
            path.write_text(updated)
        return path

    def measure(slot, materials, staged):
        root = guest.pilot.OUT / "trials" / slot["id"]
        original_launch = guest.pilot.wss.launch
        def watch(stack, ns, log, *args):
            process = original_launch(stack, ns, log, *args)
            if log.name in ("peer-0.log", "peer-1.log"):
                role = "client" if log.name == "peer-0.log" else "server"
                def save():
                    hits = [m[0] for line in log.read_text(errors="replace").splitlines() if (m := SECRET_FAULT.search(line))]
                    (root / f"secret-{role}.log").write_text("".join(h + "\n" for h in hits))
                stack.callback(save)
            return process
        with patch.object(guest.pilot.wss, "launch", watch):
            return original_measure(slot, materials, staged)

    with patch.object(guest, "peer_config", config), patch.object(guest, "measure", measure):
        return guest.main()


if __name__ == "__main__":
    main()
