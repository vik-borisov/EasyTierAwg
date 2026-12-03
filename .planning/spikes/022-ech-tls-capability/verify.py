#!/usr/bin/env python3
import argparse
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    parser = argparse.ArgumentParser(description="Verify the ECH capability experiment.")
    parser.add_argument("evidence", type=Path)
    evidence = parser.parse_args().evidence

    baseline = {
        f"{profile} ech=NotOffered outer_sni=inner.lab.test"
        for profile in ("pinned-main-peer", "pinned-main-public-ca", "pinned-main-configured-wss")
    }
    hpke = "rustls-ring-with-explicit-hpke ech=Offered outer_sni=public.lab.test"
    native_lines = (evidence / "rustls-ring.txt").read_text().splitlines()
    hpke_lines = (evidence / "rustls-hpke.txt").read_text().splitlines()
    require(len(native_lines) == 3 and set(native_lines) == baseline, "unexpected Rustls baselines")
    require(len(hpke_lines) == 4 and set(hpke_lines) == baseline | {hpke}, "unexpected HPKE control")

    report = json.loads((evidence / "go-loopback.json").read_text())
    rows = report["Results"]
    require(
        report["AllPassed"] is True and len(rows) == 21 and all(row["passed"] for row in rows),
        "expected the full 004 Go control matrix to pass",
    )
    accepted = next(row for row in rows if row["scenario"] == "ech_accepted")
    client, server = accepted["client"], accepted["server"]
    require(
        accepted["dns"]["query_type"] == 65
        and accepted["dns"]["svcparam_ech_key_5_present"]
        and server["ech_extension_on_wire"]
        and client["ech_accepted"]
        and server["ech_accepted"]
        and client["verified_certificate_name"] == server["handshake_sni"] == "inner.lab.test"
        and server["outer_sni"] == "public.lab.test",
        "expected ECH accepted with the authenticated inner name and observed outer name",
    )
    require(
        client["http_status"] == 200
        and client["payload_bytes"] == server["upload_bytes"] == 256 * 1024
        and server["upload_verified"]
        and client["payload_sha256"] == report["PayloadSHA256"]
        and server["upload_sha256"] == report["UploadSHA256"],
        "expected verified synthetic data in both directions",
    )
    print("Rustls: 3 pinned builders did not offer ECH; explicit HPKE control offered ECH")
    print("Go: 21/21 controls; ECH accepted by both sides with 256 KiB verified each way")


if __name__ == "__main__":
    main()
