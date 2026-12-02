def wire_word($version):
  if $version == 1 then "00000001"
  elif $version == 2 then "6b3343cf"
  else error("unknown QUIC arm")
  end;
def header_matches($version):
  .first_five_hex[-8:] == wire_word($version);

. as $run
| .all_passed
  and .trials_per_matching_arm >= 1
  and .expected_payload_bytes == 262144
  and .expected_payload_sha256 == "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
  and (.tls_leaf_sha256 | test("^[0-9a-f]{64}$"))
  and ([.results[] | select(.client_requested == 1 and .server_configured == 1)] | length) == .trials_per_matching_arm
  and ([.results[] | select(.client_requested == 2 and .server_configured == 2)] | length) == .trials_per_matching_arm
  and ([.results[] | select(.client_requested != .server_configured) | [.client_requested, .server_configured]] | sort) == [[1, 2], [2, 1]]
  and all(.results[];
    . as $attempt
    | .passed
      and all(.wire.c2s.long_headers[]; header_matches($attempt.client_requested))
      and .wire.c2s.long_headers[0].kind == "initial"
      and .wire.c2s.long_headers[0].udp_bytes >= 1200
      and (if .client_requested == .server_configured then
        .client.alpn == "h3" and .server.alpn == "h3"
        and .client.verified_peer_leaf_sha256 == $run.tls_leaf_sha256
        and .client.http_status == 200 and .server.http_requests == 1
        and .client.payload_bytes == $run.expected_payload_bytes
        and .client.payload_sha256 == $run.expected_payload_sha256
        and all(.wire.s2c.long_headers[]; header_matches($attempt.server_configured))
        and any(.wire.s2c.long_headers[];
          .kind == "initial" and .dcid == $attempt.wire.c2s.long_headers[0].scid)
      else
        (.client.alpn == null) and (.client.http_status == null)
        and (.client.payload_bytes == null) and (.server.http_requests == null)
        and .error.type == "ConnectionError"
        and all(.wire.s2c.long_headers[]; .first_five_hex[-8:] == "00000000")
        and any(.wire.s2c.long_headers[];
          .kind == "version_negotiation"
          and .dcid == $attempt.wire.c2s.long_headers[0].scid
          and .scid == $attempt.wire.c2s.long_headers[0].dcid
          and .offered_versions == ["0x" + wire_word($attempt.server_configured)])
      end)
  )
