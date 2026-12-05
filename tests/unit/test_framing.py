"""Unit tests for canonical wire framing and shared plaintext validator (Phase 2)."""

from __future__ import annotations

import struct
import pytest

from entropy_ledger.framing import (
    AUTH_INPUT_SIZE,
    DIR_A_TO_B,
    DIR_B_TO_A,
    FRAME_SIZE,
    FRAME_TYPE_TEXT,
    HEADER_SIZE,
    MAGIC,
    MAX_PAYLOAD_LEN,
    PACKET_SIZE,
    TAG_SIZE,
    VERSION,
    FramingError,
    PacketHeader,
    build_packet,
    encode_header,
    encode_plaintext_frame,
    parse_packet,
    parse_plaintext_frame,
)


def _valid_wire(direction: int = 0, slot_index: int = 0) -> bytes:
    hdr = PacketHeader(direction=direction, epoch_id=bytes(range(16)), slot_index=slot_index)
    return build_packet(hdr, b"\x11" * FRAME_SIZE, b"\x22" * TAG_SIZE)


def test_every_invalid_length_0_to_1073_and_large_rejected() -> None:
    """Every packet length != 1072 must be rejected before checking other fields."""
    valid = _valid_wire()
    for length in list(range(0, PACKET_SIZE + 2)) + [2048, 8192]:
        if length == PACKET_SIZE:
            parsed = parse_packet(valid)
            assert parsed.raw == valid
            continue
        blob = (valid * ((length // PACKET_SIZE) + 1))[:length]
        with pytest.raises(FramingError, match="length"):
            parse_packet(blob)


def test_each_header_field_invalid_one_at_a_time() -> None:
    base = bytearray(_valid_wire())

    # Bad magic
    bad_magic = bytearray(base)
    bad_magic[0:4] = b"EL02"
    with pytest.raises(FramingError, match="magic"):
        parse_packet(bytes(bad_magic))

    # Bad version (0 and 2)
    for bad_ver in (0, 2, 255):
        bad = bytearray(base)
        bad[4] = bad_ver
        with pytest.raises(FramingError, match="version"):
            parse_packet(bytes(bad))

    # Bad direction (2, 255)
    for bad_dir in (2, 255):
        bad = bytearray(base)
        bad[5] = bad_dir
        with pytest.raises(FramingError, match="direction"):
            parse_packet(bytes(bad))

    # Nonzero reserved bytes
    for offset in (6, 7):
        bad = bytearray(base)
        bad[offset] = 1
        with pytest.raises(FramingError, match="reserved"):
            parse_packet(bytes(bad))


def test_slot_index_boundaries() -> None:
    for idx in (0, 1, 999_999, (1 << 63) - 1, (1 << 64) - 1):
        wire = _valid_wire(direction=DIR_B_TO_A, slot_index=idx)
        parsed = parse_packet(wire)
        assert parsed.header.slot_index == idx
        assert parsed.header.direction == DIR_B_TO_A
        assert len(parsed.auth_input) == AUTH_INPUT_SIZE

    with pytest.raises(FramingError):
        PacketHeader(direction=0, epoch_id=b"\x00" * 16, slot_index=-1)
    with pytest.raises(FramingError):
        PacketHeader(direction=0, epoch_id=b"\x00" * 16, slot_index=1 << 64)


def test_plaintext_frame_boundaries_L0_L1_L1021_multibyte_bom_nul() -> None:
    # L = 0 (empty payload is legal)
    f0 = encode_plaintext_frame("")
    assert len(f0) == FRAME_SIZE
    assert f0[0] == FRAME_TYPE_TEXT
    assert f0[1:3] == b"\x00\x00"
    assert f0[3:] == b"\x00" * MAX_PAYLOAD_LEN
    assert parse_plaintext_frame(f0) == ""

    # L = 1
    f1 = encode_plaintext_frame("A")
    assert parse_plaintext_frame(f1) == "A"

    # L = 1021 with 4-byte UTF-8 character ending at last byte (1017 ASCII + 4-byte emoji)
    text_max = ("a" * 1017) + "\U0001F680"
    assert len(text_max.encode("utf-8")) == MAX_PAYLOAD_LEN
    fmax = encode_plaintext_frame(text_max)
    assert parse_plaintext_frame(fmax) == text_max

    # L = 1022 rejected
    with pytest.raises(FramingError, match="too long"):
        encode_plaintext_frame("a" * (MAX_PAYLOAD_LEN + 1))

    # UTF-8 BOM (U+FEFF) and NUL (U+0000) preserved verbatim without normalization
    bom_nul = "\ufeff\x00e\u0301"  # decomposed e + acute must NOT be normalized
    fb = encode_plaintext_frame(bom_nul)
    assert parse_plaintext_frame(fb) == bom_nul


def test_plaintext_frame_rejects_bad_types_lengths_padding_and_invalid_utf8() -> None:
    # Type 0, type 2 (removed in v1), type 255
    for bad_type in (0, 2, 255):
        raw = bytes([bad_type, 0, 0]) + b"\x00" * MAX_PAYLOAD_LEN
        with pytest.raises(FramingError, match="type"):
            parse_plaintext_frame(raw)

    # Length 1022 and 65535
    for bad_len in (1022, 65535):
        raw = bytes([FRAME_TYPE_TEXT]) + struct.pack(">H", bad_len) + b"\x00" * MAX_PAYLOAD_LEN
        with pytest.raises(FramingError, match="length"):
            parse_plaintext_frame(raw)

    # Nonzero trailing padding
    raw = bytearray(encode_plaintext_frame("hi"))
    raw[-1] = 0x01
    with pytest.raises(FramingError, match="padding"):
        parse_plaintext_frame(bytes(raw))

    # Every class of invalid RFC 3629 UTF-8
    invalid_utf8_samples = [
        b"\x80",                    # stray continuation byte
        b"\xc0\xaf",                # overlong 2-byte '/'
        b"\xe0\x80\xaf",            # overlong 3-byte '/'
        b"\xf0\x80\x80\xaf",        # overlong 4-byte '/'
        b"\xed\xa0\x80",            # UTF-16 high surrogate U+D800
        b"\xed\xbf\xbf",            # UTF-16 low surrogate U+DFFF
        b"\xf4\x90\x80\x80",        # > U+10FFFF (U+110000)
        b"\xf8\x88\x80\x80\x80",    # 5-byte sequence
        b"\xe2\x82",                # truncated 3-byte sequence
        b"\xff",                    # invalid byte 0xFF
    ]
    for sample in invalid_utf8_samples:
        frame = (
            bytes([FRAME_TYPE_TEXT])
            + len(sample).to_bytes(2, "big")
            + sample
            + b"\x00" * (MAX_PAYLOAD_LEN - len(sample))
        )
        with pytest.raises(FramingError, match="UTF-8"):
            parse_plaintext_frame(frame)

    # Lone surrogate in Python str rejected by sender encoder
    with pytest.raises(FramingError, match="Unicode"):
        encode_plaintext_frame("\ud800")
