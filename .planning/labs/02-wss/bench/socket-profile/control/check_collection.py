#!/usr/bin/env python3
"""Verify the additional native process switch before accepting a control preflight."""
import importlib.util
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("socket_receipt", HERE.parent / "check_collection.py")
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    reg = receipt.old.read(root / "registration.json")
    receipt.old.MODES["D"] = reg["modes"]["D"]
    for slot in reg["schedule"][sys.argv[2]]:
        folder = root / sys.argv[2] / "evidence/slots" / slot["id"]
        row = receipt.old.read(folder / "row.json")
        proof = receipt.old.read(folder / "processes.json")
        server = proof["server"]
        setting = reg["modes"][slot["mode"]]["server_write_buffer"]
        receipt.require(proof["client"]["write_buffer_env"] is None and not proof["client"]["write_buffer_markers"]
                        and server["write_buffer_env"] == setting, "client/server switch differs from the schedule")
        local, peer = row["dial"]["server_socket"]
        marker = f"wss_server_write_buffer={setting or '0'} role=server local_addr={local} peer_addr={peer}"
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        receipt.require(marker in [ansi.sub("", line) for line in server["write_buffer_markers"]],
                        "accepted native server did not report this buffer mode on the delivered socket")
    receipt.main()
