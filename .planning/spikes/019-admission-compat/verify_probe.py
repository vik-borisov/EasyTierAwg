#!/usr/bin/env python3
"""Verify the current-main admission-only wire observations."""

import argparse
from collections import Counter
import json
from pathlib import Path


EXPECTED = {
    "stock-stock": (True, None, None, True),
    "zero-stock": (False, None, "initiator peer_id mismatch", False),
    "stock-zero": (False, "peer_id mismatch", None, True),
    "zero-zero": (False, None, "initiator peer_id mismatch", False),
    "wrong-secret": (False, None, "invalid network secret proof", False),
    "wrong-pin": (False, "pinned remote static pubkey mismatch", None, False),
}


def verify(path: Path) -> dict:
    observed = Counter()
    complete = set()
    for line in path.read_text().splitlines():
        row = json.loads(line)
        scenario = row["scenario"]
        trial = row["trial"]
        if (scenario, trial) in complete or trial not in range(1, 4):
            raise ValueError(f"{scenario}: duplicate or invalid trial {trial}")
        complete.add((scenario, trial))
        admission, client_error, server_error, server_root = EXPECTED[scenario]
        if row["admitted"] is not admission or row["server_root"] is not server_root:
            raise ValueError(f"{scenario} {trial}: unexpected admission state")
        expected_peers = (2, 1) if admission else (None, None)
        if (row["client_remote"], row["server_remote"]) != expected_peers:
            raise ValueError(f"{scenario} {trial}: unexpected authenticated peer IDs")
        for side, expected_error in (("client", client_error), ("server", server_error)):
            if expected_error and expected_error not in (row[f"{side}_error"] or ""):
                raise ValueError(f"{scenario} {trial}: missing {side} diagnostic")
            frames = row[f"{side}_headers"]
            no_ids = (side == "client" and scenario.startswith("zero-")) or (
                side == "server" and scenario.endswith("-zero")
            )
            if not frames or any(len(frame) != 3 or frame[0] not in {13, 14, 15} for frame in frames):
                raise ValueError(f"{scenario} {trial}: invalid {side} Noise headers")
            if no_ids != all(frame[1:] == [0, 0] for frame in frames):
                raise ValueError(f"{scenario} {trial}: unexpected {side} header IDs")
        observed[scenario] += int(admission)
    if complete != {(scenario, trial) for scenario in EXPECTED for trial in range(1, 4)}:
        raise ValueError("incomplete coverage")
    return {
        "kind": "peerconn-ring",
        "cases": len(complete),
        "admitted_per_scenario": dict(observed),
        "trials_per_scenario": 3,
        "header_only_rolling_upgrade": "INVALIDATED",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    print(json.dumps(verify(parser.parse_args().observations), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
