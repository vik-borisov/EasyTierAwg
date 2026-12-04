#!/usr/bin/env python3
"""Passively record two positive native WSS handshakes on a private veth pair."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import host

if __name__ == "__main__":
    host.run(host.arguments(__doc__), guest=HERE / "guest.py")
