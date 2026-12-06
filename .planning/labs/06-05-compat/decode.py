"""Decode the lab's QUIC v1/v2 captures using test-only TLS key logs.

Packet protection follows RFC 9001 and RFC 9369. The lab pins the TLS
cipher suite to TLS_AES_128_GCM_SHA256.
"""

from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


V1 = 0x00000001
V2 = 0x6B3343CF
INITIAL_SALTS = {
    V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
RETRY_KEYS = {
    V1: (
        bytes.fromhex("be0c690b9f66575a1d766b54e368c84e"),
        bytes.fromhex("461599d35d632bf2239825bb"),
    ),
    V2: (
        bytes.fromhex("8fb4b01b56ac48e260fbcbcead7ccc92"),
        bytes.fromhex("d86969bc2d7c6d9990efb04a"),
    ),
}
LONG_TYPES = {
    V1: ("initial", "0rtt", "handshake", "retry"),
    V2: ("retry", "initial", "0rtt", "handshake"),
}
KEY_LOG_LABELS = {
    ("c2s", "0rtt"): "CLIENT_EARLY_TRAFFIC_SECRET",
    ("c2s", "handshake"): "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    ("s2c", "handshake"): "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    ("c2s", "1rtt"): "CLIENT_TRAFFIC_SECRET_0",
    ("s2c", "1rtt"): "SERVER_TRAFFIC_SECRET_0",
}
HELLO_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
TLS_TYPES = {
    1: "client_hello",
    2: "server_hello",
    4: "new_session_ticket",
    8: "encrypted_extensions",
    11: "certificate",
    13: "certificate_request",
    15: "certificate_verify",
    20: "finished",
    25: "compressed_certificate",
}


class Reader:
    def __init__(self, data, offset=0):
        self.data = data
        self.offset = offset

    def __bool__(self):
        return self.offset < len(self.data)

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise ValueError("truncated packet or message")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def rest(self):
        return self.take(len(self.data) - self.offset)

    def uint(self, size):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size):
        return self.take(self.uint(size))

    def varint(self):
        width = 1 << (self.uint(1) >> 6)
        self.offset -= 1
        return self.uint(width) & ((1 << (8 * width - 2)) - 1)

    def skip_vars(self, count):
        for _ in range(count):
            self.varint()


def expand_label(secret, label, size):
    # All uses in this decoder need no more than one SHA-256 output block.
    label = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes([len(label)]) + label + b"\0"
    return hmac.digest(secret, info + b"\1", "sha256")[:size]


def initial_secret(dcid, direction, version):
    secret = hmac.digest(INITIAL_SALTS[version], dcid, "sha256")
    return expand_label(secret, b"client in" if direction == "c2s" else b"server in", 32)


@dataclass
class PacketKeys:
    aead: AESGCM
    iv: int
    hp: Cipher

    @classmethod
    def derive(cls, secret, version, generation):
        prefix = b"quic " if version == V1 else b"quicv2 "
        hp = expand_label(secret, prefix + b"hp", 16)
        for _ in range(generation):
            secret = expand_label(secret, prefix + b"ku", 32)
        key = expand_label(secret, prefix + b"key", 16)
        iv = int.from_bytes(expand_label(secret, prefix + b"iv", 12), "big")
        return cls(AESGCM(key), iv, Cipher(algorithms.AES(hp), modes.ECB()))

    def decrypt(self, data, pn_offset, highest_pn, short=False, generation=0):
        sample = data[pn_offset + 4:pn_offset + 20]
        if len(sample) != 16:
            return None
        cipher = self.hp.encryptor()
        mask = cipher.update(sample) + cipher.finalize()
        flags = data[0] ^ (mask[0] & (0x1F if short else 0x0F))
        pn_length = (flags & 3) + 1
        pn_bytes = bytes(
            byte ^ mask[index + 1]
            for index, byte in enumerate(data[pn_offset:pn_offset + pn_length])
        )
        pn = decode_packet_number(
            int.from_bytes(pn_bytes, "big"), 8 * pn_length, highest_pn + 1
        )
        associated_data = bytes([flags]) + data[1:pn_offset] + pn_bytes
        try:
            plaintext = self.aead.decrypt(
                (self.iv ^ pn).to_bytes(12, "big"),
                data[pn_offset + pn_length:],
                associated_data,
            )
        except InvalidTag:
            return None
        if short and ((flags >> 2) & 1) != generation % 2:
            return None
        return pn, plaintext


def decode_packet_number(truncated, bits, expected):
    window = 1 << bits
    half_window = window // 2
    candidate = (expected & ~(window - 1)) | truncated
    if candidate <= expected - half_window and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + half_window and candidate >= window:
        return candidate - window
    return candidate


def read_keylog(paths):
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    keyed = {}
    for path in paths:
        for line in Path(path).read_text().splitlines():
            fields = line.split()
            if not fields or fields[0].startswith("#"):
                continue
            if len(fields) != 3:
                raise ValueError(f"malformed TLS keylog entry in {path}")
            label, random, secret = fields
            if label not in KEY_LOG_LABELS.values():
                continue
            if len(random) != 64 or len(secret) != 64:
                raise ValueError("trace requires TLS_AES_128_GCM_SHA256 traffic secrets")
            secret = bytes.fromhex(secret)
            known = keyed.setdefault(random.lower(), {})
            if known.setdefault(label, secret) != secret:
                raise ValueError("conflicting TLS keylog entries")
    return keyed


def long_header(data):
    reader = Reader(data, 1)
    version = reader.uint(4)
    dcid, scid = reader.vector(1), reader.vector(1)
    header = {
        "dcid": dcid.hex(),
        "scid": scid.hex(),
        "wire_version": version,
        "version": version,
    }
    if version == 0:
        header["type"] = "vn"
        header["versions"] = []
        while reader:
            header["versions"].append(reader.uint(4))
        return header, None, len(data)

    if version not in LONG_TYPES:
        header["type"] = "unsupported"
        return header, None, len(data)

    packet_type = LONG_TYPES[version][(data[0] >> 4) & 3]
    header["type"] = packet_type
    if packet_type == "retry":
        if len(data) - reader.offset < 16:
            raise ValueError("truncated Retry integrity tag")
        header["retry_token"] = data[reader.offset:-16].hex()
        return header, None, len(data)
    if packet_type == "initial":
        header["token"] = reader.take(reader.varint()).hex()
    payload_size = reader.varint()
    end = reader.offset + payload_size
    if end > len(data):
        raise ValueError("truncated coalesced QUIC packet")
    return header, reader.offset, end


SINGLE_VAR_FRAMES = {0x10, 0x12, 0x13, 0x14, 0x16, 0x17, 0x19}
TWO_VAR_FRAMES = {0x05, 0x11, 0x15}


def packet_frames(plaintext):
    reader = Reader(plaintext)
    result = {
        "crypto": [],
        "streams": [],
        "stream_bytes": 0,
        "handshake_done": False,
        "new_cids": [],
        "new_tokens": [],
        "close": False,
    }
    while reader:
        frame = reader.varint()
        if frame == 0:
            while reader and reader.data[reader.offset] == 0:
                reader.offset += 1
        elif frame in (0x01, 0x1F):
            continue
        elif frame in (0x02, 0x03):
            reader.skip_vars(2)
            ranges = reader.varint()
            reader.varint()
            reader.skip_vars(ranges * 2 + (3 if frame == 0x03 else 0))
        elif frame == 0x04:
            reader.skip_vars(3)
        elif frame in SINGLE_VAR_FRAMES:
            reader.skip_vars(1)
        elif frame in TWO_VAR_FRAMES:
            reader.skip_vars(2)
        elif frame == 0x06:
            offset = reader.varint()
            chunk = reader.take(reader.varint())
            result["crypto"].append({"offset": offset, "length": len(chunk), "data": chunk.hex()})
        elif frame == 0x07:
            result["new_tokens"].append(reader.take(reader.varint()).hex())
        elif 0x08 <= frame <= 0x0F:
            stream = reader.varint()
            offset = reader.varint() if frame & 4 else 0
            contents = reader.take(reader.varint()) if frame & 2 else reader.rest()
            result["stream_bytes"] += len(contents)
            result["streams"].append({
                "id": stream,
                "offset": offset,
                "length": len(contents),
                "fin": bool(frame & 1),
                "sha256": hashlib.sha256(contents).hexdigest(),
            })
        elif frame == 0x18:
            reader.skip_vars(2)
            result["new_cids"].append(reader.vector(1).hex())
            reader.take(16)
        elif frame in (0x1A, 0x1B):
            reader.take(8)
        elif frame in (0x1C, 0x1D):
            reader.skip_vars(2 if frame == 0x1C else 1)
            reader.take(reader.varint())
            result["close"] = True
        elif frame == 0x1E:
            result["handshake_done"] = True
        elif frame in (0x30, 0x31):
            length = reader.varint() if frame & 1 else len(reader.data) - reader.offset
            reader.take(length)
        elif frame == 0xAF:
            reader.skip_vars(4)
        else:
            raise ValueError(f"unexpected QUIC frame {frame:#x} in lab capture")
    return result


def version_information(data):
    reader = Reader(data)
    result = {}
    while reader:
        code = reader.varint()
        value = reader.take(reader.varint())
        if code != 0x11:
            continue
        if len(value) < 4 or len(value) % 4:
            raise ValueError("malformed version_information parameter")
        info = Reader(value)
        result["chosen_version"] = info.uint(4)
        result["available_versions"] = []
        while info:
            result["available_versions"].append(info.uint(4))
    return result


def tls_extensions(reader):
    result = {"early_data": False, "pre_shared_key": False}
    extensions = Reader(reader.vector(2))
    while extensions:
        extension = extensions.uint(2)
        value = extensions.vector(2)
        if extension == 0x39:
            result.update(version_information(value))
        elif extension == 0x2A:
            result["early_data"] = True
        elif extension == 0x29:
            result["pre_shared_key"] = True
    return result


def tls_details(code, body):
    result = {"type": TLS_TYPES.get(code, f"tls_{code}"), "tls_type": code}
    reader = Reader(body)
    if code == 1:
        reader.take(2)
        result["client_random"] = reader.take(32).hex()
        reader.vector(1)
        reader.vector(2)
        reader.vector(1)
        result.update(tls_extensions(reader))
    elif code == 2:
        reader.take(2)
        if reader.take(32) == HELLO_RETRY_RANDOM:
            result["type"] = "hello_retry_request"
        reader.vector(1)
        result["cipher_suite"] = reader.uint(2)
        if result["cipher_suite"] != 0x1301:
            raise ValueError("trace uses a cipher suite other than TLS_AES_128_GCM_SHA256")
    elif code == 8:
        result.update(tls_extensions(reader))
    return result


@dataclass
class CryptoStream:
    by_offset: dict = field(default_factory=dict)
    contiguous_end: int = 0
    parsed_end: int = 0

    def receive(self, offset, data):
        for index, byte in enumerate(data, offset):
            if self.by_offset.setdefault(index, byte) != byte:
                raise ValueError("conflicting retransmitted CRYPTO bytes")
        while self.contiguous_end in self.by_offset:
            self.contiguous_end += 1
        messages = []
        while self.contiguous_end >= self.parsed_end + 4:
            offset = self.parsed_end
            header = bytes(self.by_offset[i] for i in range(offset, offset + 4))
            end = offset + 4 + int.from_bytes(header[1:], "big")
            if self.contiguous_end < end:
                break
            message = bytes(self.by_offset[i] for i in range(offset + 4, end))
            details = tls_details(header[0], message)
            details.update(offset=offset, length=end - offset)
            messages.append(details)
            self.parsed_end = end
        return messages


@dataclass
class Attempt:
    index: int
    original_dcid: bytes
    original_version: int
    client_cids: set = field(default_factory=set)
    server_cids: set = field(default_factory=set)
    retry_cids: list = field(default_factory=list)
    saw_vn: bool = False
    client_random: str = ""
    selected_version: int = 0
    largest_pn: dict = field(default_factory=dict)
    generation: dict = field(default_factory=dict)
    streams: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict)

    def source_cids(self, direction):
        return self.client_cids if direction == "c2s" else self.server_cids

    def target_cids(self, direction):
        return self.server_cids if direction == "c2s" else self.client_cids

    def packet_keys(self, secret, version, generation):
        scope = secret, version, generation
        if scope not in self.keys:
            self.keys[scope] = PacketKeys.derive(secret, version, generation)
        return self.keys[scope]


class Decoder:
    def __init__(self, keylog):
        self.keylog = keylog
        self.attempts = []
        self.packets = []
        self.tls = []

    def attempt_for_long(self, record):
        direction = record["direction"]
        scid = bytes.fromhex(record["scid"])
        dcid = bytes.fromhex(record["dcid"])
        matches = [
            attempt for attempt in reversed(self.attempts)
            if (direction == "c2s" and scid in attempt.client_cids)
            or dcid in attempt.target_cids(direction)
        ]
        attempt = matches[0] if matches else None
        if direction == "c2s" and record["type"] in ("initial", "unsupported"):
            if attempt is None or (
                attempt.saw_vn and record["version"] != attempt.original_version
            ):
                attempt = Attempt(len(self.attempts), dcid, record["version"])
                attempt.client_cids.add(scid)
                self.attempts.append(attempt)
        return attempt

    def handle_crypto(self, attempt, record):
        if not record["crypto"]:
            return
        direction = record["direction"]
        packet_type = record["type"]
        if direction == "s2c" and packet_type == "initial" and not attempt.selected_version:
            attempt.selected_version = record["version"]
        stream = attempt.streams.setdefault((direction, packet_type), CryptoStream())
        for frame in record["crypto"]:
            for message in stream.receive(frame["offset"], bytes.fromhex(frame["data"])):
                if message["type"] == "client_hello":
                    random = message["client_random"]
                    if attempt.client_random and random != attempt.client_random:
                        raise ValueError("ClientHello random changed within one attempt")
                    attempt.client_random = random
                message.update(
                    direction=direction,
                    space=packet_type,
                    time=record["time"],
                    packet_index=record["index"],
                    datagram_index=record["datagram_index"],
                    attempt=attempt.index,
                    version=record["version"],
                    client_random=attempt.client_random,
                )
                self.tls.append(message)

    def decrypted(self, attempt, record, decoded, generation=None):
        pn, plaintext = decoded
        direction = record["direction"]
        space = {"0rtt": "1rtt"}.get(record["type"], record["type"])
        pn_scope = direction, space
        attempt.largest_pn[pn_scope] = max(pn, attempt.largest_pn.get(pn_scope, -1))
        record.update(attempt=attempt.index, pn=pn)
        record.update(packet_frames(plaintext))
        if generation is not None:
            record["key_generation"] = generation
            attempt.generation[direction] = max(generation, attempt.generation.get(direction, 0))
        attempt.source_cids(direction).update(bytes.fromhex(cid) for cid in record["new_cids"])
        self.handle_crypto(attempt, record)

    def handle_long(self, record, data, pn_offset):
        packet_type = record["type"]
        attempt = self.attempt_for_long(record)
        if attempt is None:
            record["decryption_error"] = "no matching Initial"
            return
        record["attempt"] = attempt.index
        direction = record["direction"]
        version = record["version"]
        if packet_type == "vn":
            attempt.saw_vn = True
        if packet_type in ("vn", "unsupported"):
            return
        scid = bytes.fromhex(record["scid"])
        if packet_type == "retry":
            key, nonce = RETRY_KEYS[version]
            original = attempt.original_dcid
            pseudo_packet = bytes([len(original)]) + original + data[:-16]
            tag = AESGCM(key).encrypt(nonce, b"", pseudo_packet)
            valid = hmac.compare_digest(tag, data[-16:])
            record["retry_integrity_valid"] = valid
            if valid and version == attempt.original_version and direction == "s2c":
                attempt.retry_cids.append(scid)
                attempt.server_cids.add(scid)
            return
        space = {"0rtt": "1rtt"}.get(packet_type, packet_type)
        largest = attempt.largest_pn.get((direction, space), -1)
        if packet_type == "initial":
            secrets = [
                initial_secret(cid, direction, version)
                for cid in reversed([attempt.original_dcid, *attempt.retry_cids])
            ]
        else:
            secret = self.keylog.get(attempt.client_random, {}).get(
                KEY_LOG_LABELS.get((direction, packet_type))
            )
            if secret is None:
                record["decryption_error"] = "missing traffic secret in TLS keylog"
                return
            secrets = [secret]

        for secret in secrets:
            decoded = attempt.packet_keys(secret, version, 0).decrypt(data, pn_offset, largest)
            if decoded is not None:
                attempt.source_cids(direction).add(scid)
                self.decrypted(attempt, record, decoded)
                return
        record["decryption_error"] = "packet authentication failed"

    def handle_short(self, record, data):
        direction = record["direction"]
        for attempt in reversed(self.attempts):
            if not attempt.selected_version:
                continue
            secret = self.keylog.get(attempt.client_random, {}).get(
                KEY_LOG_LABELS[(direction, "1rtt")]
            )
            if secret is None:
                continue
            current = attempt.generation.get(direction, 0)
            generation_candidates = (current, current + 1, current - 1) if current else (0, 1)
            largest = attempt.largest_pn.get((direction, "1rtt"), -1)
            version = attempt.selected_version
            alternate = V2 if version == V1 else V1
            cids = sorted(attempt.target_cids(direction), key=len, reverse=True)
            for cid in cids:
                if not data.startswith(cid, 1):
                    continue
                pn_offset = 1 + len(cid)
                for generation in generation_candidates:
                    decoded = attempt.packet_keys(secret, version, generation).decrypt(
                        data, pn_offset, largest, short=True, generation=generation
                    )
                    if decoded is None:
                        continue
                    wrong = attempt.packet_keys(secret, alternate, generation).decrypt(
                        data, pn_offset, largest, short=True, generation=generation
                    )
                    record.update(
                        dcid=cid.hex(),
                        version=version,
                        wrong_version_rejected=wrong is None,
                    )
                    self.decrypted(attempt, record, decoded, generation)
                    return
        record["decryption_error"] = "short header did not authenticate with selected version"

    def datagram(self, direction, time, payload, index):
        if direction not in ("c2s", "s2c"):
            raise ValueError(f"unknown UDP direction {direction!r}")
        while payload:
            record = {
                "index": len(self.packets),
                "datagram_index": index,
                "direction": direction,
                "time": time,
                "decryption_error": None,
                "pn": None,
                "crypto": [],
                "stream_bytes": 0,
                "handshake_done": False,
            }
            if payload[0] & 0x80:
                header, pn_offset, length = long_header(payload)
                record.update(header)
                self.handle_long(record, payload[:length], pn_offset)
                payload = payload[length:]
                if payload and not any(payload):
                    # Some peers pad the UDP payload after a length-delimited packet.
                    payload = b""
            else:
                record.update(type="1rtt", wire_version=None, version=None)
                self.handle_short(record, payload)
                payload = b""
            self.packets.append(record)


def decode_trace(datagrams, keylog_path):
    """Decode relay entries (direction, timestamp, UDP payload) in capture order.

    The return value contains JSON-compatible packet and reassembled TLS message
    events. A TLS event inherits the index and time of the packet that completed
    the necessary CRYPTO range. Packet indices are zero-based. Key log paths
    may be supplied as one path or a sequence of paths.
    """
    decoder = Decoder(read_keylog(keylog_path))
    for index, (direction, time, payload) in enumerate(datagrams):
        decoder.datagram(direction, time, payload, index)
    return {"packets": decoder.packets, "tls": decoder.tls}
