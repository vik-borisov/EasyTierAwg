#!/usr/bin/env python3
"""Verify the independently serialized admission headers and compare TCP frame sizes."""

import argparse
import json
from pathlib import Path


BEFORE = "bea3953925fd95514145e9fa158b595e20655b87"
AFTER = "d608509fb8610a198061ee447609f295906a8037"
CLIENT_ID = 0x514B2BA1
SERVER_ID = 0x7A31935D
SCENARIOS = {
    "secure-fresh": True,
    "secure-repeat": True,
    "basic-fresh": True,
    "secure-wrong-secret": False,
    "basic-wrong-secret": False,
    "credential-trusted": True,
    "credential-untrusted": False,
}
DIRECTIONS = ("client_to_server", "server_to_client")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_rows(log, anonymous):
    rows = {}
    source = log.read_text(encoding="utf-8")
    require("test result: ok. 1 passed" in source, f"{log}: observer test did not pass")
    for line in source.splitlines():
        if not line.startswith("DPI010 "):
            continue
        row = json.loads(line.removeprefix("DPI010 "))
        trial, scenario = row["trial"], row["scenario"]
        require((trial, scenario) not in rows, f"{log}: duplicate {trial}, {scenario}")
        expected = SCENARIOS[scenario]
        require(row["client_admitted"] is row["server_admitted"] is expected, f"{log}: admission {scenario}")
        require(
            row["client_authenticated_peer_id"] == (SERVER_ID if expected else None)
            and row["server_authenticated_peer_id"] == (CLIENT_ID if expected else None),
            f"{log}: authenticated identifiers {scenario}",
        )
        require(expected or not row["responder_root"], f"{log}: a rejected admission allocated a root")
        for direction, sender in zip(DIRECTIONS, (CLIENT_ID, SERVER_ID)):
            require(bool(row[direction]), f"{log}: no {direction} evidence for {scenario}")
            for index, frame in enumerate(row[direction], 1):
                header = bytes.fromhex(frame["header_hex"])
                from_id = int.from_bytes(header[:4], "little")
                to_id = int.from_bytes(header[4:8], "little")
                require(len(header) == 16 and frame["frame"] == index, f"{log}: malformed frame")
                require(header[8] == frame["packet_type"], f"{log}: wrong packet type")
                require(frame["from"] == from_id and frame["to"] == to_id, f"{log}: decoded IDs changed")
                require(
                    int.from_bytes(header[12:16], "little") == frame["noise_payload_bytes"]
                    and frame["tcp_frame_bytes"] == 4 + len(header) + frame["noise_payload_bytes"],
                    f"{log}: unexpected measured length",
                )
                if anonymous:
                    require((from_id, to_id) == (0, 0), f"{log}: identifiable admission header {scenario}")
                else:
                    require(
                        from_id == sender and to_id in (0, CLIENT_ID, SERVER_ID),
                        f"{log}: unexpected visible IDs {scenario}, {direction}",
                    )
        rows[(trial, scenario)] = row
    require(
        rows.keys() == {(trial, name) for trial in range(1, 4) for name in SCENARIOS},
        f"{log}: incomplete trial matrix",
    )
    return rows


def lengths(row):
    return {direction: [frame["tcp_frame_bytes"] for frame in row[direction]] for direction in DIRECTIONS}


def visible_fields(rows):
    return sum(
        int(frame["from"] != 0) + int(frame["to"] != 0)
        for row in rows
        for direction in DIRECTIONS
        for frame in row[direction]
    )


def compare(before_path, after_path):
    before = load_rows(before_path, anonymous=False)
    after = load_rows(after_path, anonymous=True)
    trials = []
    for key in before:
        previous, current = before[key], after[key]
        old_sizes, new_sizes = lengths(previous), lengths(current)
        trials.append({
            "trial": key[0],
            "scenario": key[1],
            "admitted": current["client_admitted"],
            "before_tcp_frame_bytes": old_sizes,
            "after_tcp_frame_bytes": new_sizes,
            "total_tcp_byte_delta": sum(map(sum, new_sizes.values())) - sum(map(sum, old_sizes.values())),
        })
    return {
        "before_revision": BEFORE,
        "after_revision": AFTER,
        "tcp_frames_before": sum(len(row[direction]) for row in before.values() for direction in DIRECTIONS),
        "tcp_frames_after": sum(len(row[direction]) for row in after.values() for direction in DIRECTIONS),
        "visible_peer_id_fields_before": visible_fields(before.values()),
        "visible_peer_id_fields_after": visible_fields(after.values()),
        "all_serialized_frame_sizes_equal": all(
            trial["before_tcp_frame_bytes"] == trial["after_tcp_frame_bytes"] for trial in trials
        ),
        "trials": trials,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.before, args.after), indent=2))


if __name__ == "__main__":
    main()
