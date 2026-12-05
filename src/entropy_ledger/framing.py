"""Strict canonical wire protocol v1 and plaintext framing (SPECIFICATION.md Section 4)."""

from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"EL01"
VERSION = 1
HEADER_SIZE = 32
FRAME_SIZE = 1024
FRAME_HEADER_SIZE = 3
MAX_PAYLOAD_LEN = FRAME_SIZE - FRAME_HEADER_SIZE  # 1021
TAG_SIZE = 16
AUTH_INPUT_SIZE = HEADER_SIZE + FRAME_SIZE  # 1056
PACKET_SIZE = HEADER_SIZE + FRAME_SIZE + TAG_SIZE  # 1072
EPOCH_ID_SIZE = 16

FRAME_TYPE_TEXT = 1
DIR_A_TO_B = 0
DIR_B_TO_A = 1
VALID_DIRECTIONS = (DIR_A_TO_B, DIR_B_TO_A)

MIN_SLOTS = 1
MAX_SLOTS = (1 << 63) - 1  # Fits signed 64-bit SQLite INTEGER

_HEADER_STRUCT = struct.Struct(">4sBBH16sQ")
assert _HEADER_STRUCT.size == HEADER_SIZE


class FramingError(ValueError):
    """Raised on any wire-format or plaintext-frame validation error."""


@dataclass(frozen=True, slots=True)
class PacketHeader:
    direction: int
    epoch_id: bytes
    slot_index: int

    def __post_init__(self) -> None:
        if self.direction not in VALID_DIRECTIONS:
            raise FramingError(f"Invalid direction: {self.direction!r}")
        if not isinstance(self.epoch_id, (bytes, bytearray)) or len(self.epoch_id) != EPOCH_ID_SIZE:
            raise FramingError("epoch_id must be exactly 16 bytes")
        if not isinstance(self.slot_index, int) or isinstance(self.slot_index, bool):
            raise FramingError("slot_index must be an integer")
        if not (0 <= self.slot_index <= (1 << 64) - 1):
            raise FramingError(f"slot_index out of uint64 range: {self.slot_index}")


@dataclass(frozen=True, slots=True)
class WirePacket:
    header: PacketHeader
    ciphertext: bytes
    tag: bytes
    raw: bytes

    @property
    def auth_input(self) -> bytes:
        return self.raw[:AUTH_INPUT_SIZE]

    @property
    def packet_id(self) -> tuple[bytes, int, int]:
        return (self.header.epoch_id, self.header.direction, self.header.slot_index)


def encode_header(header: PacketHeader) -> bytes:
    """Encode a 32-byte v1 packet header (unsigned big-endian)."""
    return _HEADER_STRUCT.pack(
        MAGIC,
        VERSION,
        header.direction,
        0,  # reserved must be zero
        bytes(header.epoch_id),
        header.slot_index,
    )


def build_packet(header: PacketHeader, ciphertext: bytes, tag: bytes) -> bytes:
    """Assemble an exact 1,072-byte v1 wire packet."""
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != FRAME_SIZE:
        raise FramingError(f"ciphertext must be exactly {FRAME_SIZE} bytes")
    if not isinstance(tag, (bytes, bytearray)) or len(tag) != TAG_SIZE:
        raise FramingError(f"tag must be exactly {TAG_SIZE} bytes")
    wire = encode_header(header) + bytes(ciphertext) + bytes(tag)
    if len(wire) != PACKET_SIZE:
        raise FramingError(f"assembled packet length mismatch: {len(wire)}")
    return wire


def parse_packet(wire: bytes) -> WirePacket:
    """Parse and structurally validate an exact 1,072-byte v1 wire packet.

    Length is checked before any other field (SPECIFICATION.md Section 4).
    """
    if not isinstance(wire, (bytes, bytearray)):
        raise FramingError("wire packet must be bytes")
    wire_bytes = bytes(wire)
    if len(wire_bytes) != PACKET_SIZE:
        raise FramingError(f"Invalid packet length: {len(wire_bytes)} != {PACKET_SIZE}")

    magic, version, direction, reserved, epoch_id, slot_index = _HEADER_STRUCT.unpack_from(
        wire_bytes, 0
    )
    if magic != MAGIC:
        raise FramingError("Invalid packet magic")
    if version != VERSION:
        raise FramingError(f"Unsupported protocol version: {version}")
    if direction not in VALID_DIRECTIONS:
        raise FramingError(f"Invalid direction: {direction}")
    if reserved != 0:
        raise FramingError(f"Nonzero reserved field: {reserved:#06x}")

    header = PacketHeader(direction=direction, epoch_id=epoch_id, slot_index=slot_index)
    ciphertext = wire_bytes[HEADER_SIZE:AUTH_INPUT_SIZE]
    tag = wire_bytes[AUTH_INPUT_SIZE:PACKET_SIZE]
    return WirePacket(header=header, ciphertext=ciphertext, tag=tag, raw=wire_bytes)


def parse_plaintext_frame(frame: bytes) -> str:
    """Canonical plaintext frame validator and parser (shared by sender and receiver).

    Rules (SPECIFICATION.md Section 4):
    - Exact length 1,024 bytes.
    - Byte 0: type == 1 (text; type 2 removed in v1).
    - Bytes 1..2: unsigned big-endian payload length L in 0..1021.
    - Bytes 3..(3+L-1): strict RFC 3629 UTF-8 (no surrogates, no overlong encodings,
      max U+10FFFF; NUL and U+FEFF preserved; no normalization; L=0 legal).
    - Remaining bytes (3+L)..1023: all zero.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise FramingError("Plaintext frame must be bytes")
    frame_bytes = bytes(frame)
    if len(frame_bytes) != FRAME_SIZE:
        raise FramingError(f"Invalid frame length: {len(frame_bytes)} != {FRAME_SIZE}")

    frame_type = frame_bytes[0]
    if frame_type != FRAME_TYPE_TEXT:
        raise FramingError(f"Unsupported plaintext frame type: {frame_type}")

    payload_len = int.from_bytes(frame_bytes[1:3], "big")
    if payload_len > MAX_PAYLOAD_LEN:
        raise FramingError(f"Payload length out of range: {payload_len} > {MAX_PAYLOAD_LEN}")

    payload_end = FRAME_HEADER_SIZE + payload_len
    padding = frame_bytes[payload_end:]
    if any(padding):
        raise FramingError("Nonzero trailing padding in plaintext frame")

    payload = frame_bytes[FRAME_HEADER_SIZE:payload_end]
    try:
        return payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise FramingError("Payload is not valid RFC 3629 UTF-8") from exc


def encode_plaintext_frame(text: str) -> bytes:
    """Encode a UTF-8 text string into a canonical 1,024-byte plaintext frame.

    Passes the assembled frame through parse_plaintext_frame() so sender
    pre-allocation validation and receiver parsing are guaranteed identical.
    """
    if not isinstance(text, str):
        raise FramingError("Plaintext message must be a str")
    try:
        payload = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise FramingError("Text contains invalid Unicode scalar values (e.g. surrogates)") from exc

    if len(payload) > MAX_PAYLOAD_LEN:
        raise FramingError(
            f"UTF-8 payload too long: {len(payload)} bytes > {MAX_PAYLOAD_LEN} max"
        )

    pad_len = MAX_PAYLOAD_LEN - len(payload)
    frame = (
        bytes([FRAME_TYPE_TEXT])
        + len(payload).to_bytes(2, "big")
        + payload
        + (b"\x00" * pad_len)
    )
    # Mandatory shared-validator round-trip check (SPECIFICATION.md Section 4)
    decoded = parse_plaintext_frame(frame)
    if decoded != text:
        raise FramingError("Internal round-trip validation mismatch")
    return frame
