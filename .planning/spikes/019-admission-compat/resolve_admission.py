#!/usr/bin/env python3
"""Resolve the reviewed PeerConn-only transplant from the pinned anonymous-ID commit."""

import argparse
from pathlib import Path
import re


CONFLICT = re.compile(
    r"^<<<<<<< current-main\n(.*?)^=======\n(.*?)^>>>>>>> anonymous-admission\n",
    re.DOTALL | re.MULTILINE,
)


def resolve(merged: str) -> str:
    conflicts = CONFLICT.findall(merged)
    if len(conflicts) != 7:
        raise ValueError(f"expected seven pinned merge conflicts, got {len(conflicts)}")
    (basic_header, basic_identity, secure_helpers, preflight, responder, basic_server, basic_client) = conflicts
    expected = (
        "async fn send_handshake",
        "Ok(rsp)",
        "fn resumable_session",
        "if psk.is_none()",
        "let remote_peer_id",
        "Self::decode_handshake_packet",
        "self.wait_handshake_loop",
    )
    chosen_sides = (
        basic_header[0], basic_identity[0], secure_helpers[1], preflight[1],
        responder[0], basic_server[0], basic_client[0],
    )
    if not all(token in side for token, side in zip(expected, chosen_sides)):
        raise ValueError("the conflict layout changed")
    # Keep the existing basic protocol, Noise prologue, proofs, and trust checks.
    # Only Secure Mode reads peer IDs from authenticated admission messages.
    session_helper = secure_helpers[1].split("    fn resumable_session", 1)[1]
    secure_responder = responder[0].split("        let remote_peer_id = ", 1)[0]
    resolutions = iter((
        basic_header[0],
        basic_identity[0],
        "    fn resumable_session" + session_helper,
        preflight[0],
        secure_responder,
        basic_server[0],
        basic_client[0],
    ))
    result = CONFLICT.sub(lambda _: next(resolutions), merged)
    if re.search(r"^(?:<<<<<<<|=======|>>>>>>>)", result, re.MULTILINE):
        raise ValueError("unresolved conflict marker")
    # recv_next_peer_manager_packet is also shared by the legacy admission path.
    condition = "if peer_mgr_hdr.from_peer_id.get() != 0 || peer_mgr_hdr.to_peer_id.get() != 0 {"
    if result.count(condition) != 1:
        raise ValueError("unexpected anonymous header check")
    result = result.replace(
        condition,
        "if self.is_secure_mode_enabled()\n"
        "                    && (peer_mgr_hdr.from_peer_id.get() != 0\n"
        "                        || peer_mgr_hdr.to_peer_id.get() != 0)\n"
        "                {",
    )
    previous_comparison = "session.peer_static_pubkey().as_ref() == Some(remote_static_key)"
    if result.count(previous_comparison) != 1:
        raise ValueError("unexpected resumed-session key comparison")
    return result.replace(previous_comparison, "session.authenticated_by_key(remote_static_key)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("merge_output", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(resolve(args.merge_output.read_text()))


if __name__ == "__main__":
    main()
