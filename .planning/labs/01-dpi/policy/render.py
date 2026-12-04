"""Reproduce the two IPS policies for each independent lab comparison."""

import argparse
from pathlib import Path


ROOT = Path(__file__).resolve().parent
COMMON = ('http any any -> any any (msg:"DPI lab HTTP control"; flow:to_server; '
          'http.uri; content:"/dpi-control/match"; bsize:18; sid:9901001; rev:1;)')
TARGET = {
    "wss": ('tls any any -> any any (msg:"DPI lab TLS name"; flow:to_server; '
            'tls.sni; content:"wss.dpi.test"; nocase; bsize:12; sid:9901002; rev:1;)'),
    "quic": ('udp any any -> any any (msg:"DPI lab QUIC family"; '
             'app-layer-protocol:quic; sid:9901003; rev:1;)'),
    "awg": ('udp any any -> any any (msg:"DPI lab plain WireGuard initiation shape"; '
            'dsize:148; content:"|01 00 00 00|"; startswith; sid:9901004; rev:1;)'),
}


def canonical(protocol, arm):
    action = {"off": "alert", "on": "drop"}[arm]
    return "".join(f"{action} {rule}\n" for rule in (COMMON, TARGET[protocol])).encode()


def check_policy(root=ROOT):
    for protocol in TARGET:
        for arm in ("off", "on"):
            path = root / f"{protocol}-{arm}.rules"
            if path.read_bytes() != canonical(protocol, arm):
                raise ValueError(f"{path.name}: loaded bytes differ from the frozen lab policy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        for protocol in TARGET:
            for arm in ("off", "on"):
                (ROOT / f"{protocol}-{arm}.rules").write_bytes(canonical(protocol, arm))
    check_policy()
