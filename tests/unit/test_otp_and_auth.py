"""Unit tests for OTP XOR and binary Toeplitz MAC (C01, C02, C03)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from entropy_ledger.authentication import (
    SEED_BYTES,
    TAG_BYTES,
    compute_tag,
    compute_tag_fast_generic,
    compute_tag_reference,
    toeplitz_hash_bits_reference,
    verify_tag,
)
from entropy_ledger.framing import PacketHeader, build_packet, encode_plaintext_frame, parse_packet, parse_plaintext_frame
from entropy_ledger.otp import xor_exact

VECTORS_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "independent_vectors.json"


def test_otp_xor_exact_and_unequal_length_refusal() -> None:
    a = b"\xAA\x55\x00\xFF"
    b = b"\x0F\xF0\x55\xAA"
    c = xor_exact(a, b)
    assert c == b"\xA5\xA5\x55\x55"
    assert xor_exact(c, b) == a
    assert xor_exact(b"", b"") == b""

    with pytest.raises(ValueError, match="length mismatch"):
        xor_exact(b"\x00", b"\x00\x00")


def test_spec_tiny_hand_vector_n3_t2() -> None:
    """SPECIFICATION.md 5.4: n=3, t=2, s=1011, X=110 -> TX=10; mask=01 -> tag=11."""
    s_bits = [1, 0, 1, 1]
    x_bits = [1, 1, 0]
    tx = toeplitz_hash_bits_reference(s_bits, x_bits, n=3, t=2)
    assert tx == [1, 0]
    mask = [0, 1]
    assert [tx[i] ^ mask[i] for i in range(2)] == [1, 1]


def test_C02_exhaustive_tiny_toeplitz_n3_t2_and_n4_t3() -> None:
    """C02: Exhaustively confirm XOR-universality (Claim 2) and strong universality (Claim 3)."""
    for n, t in ((3, 2), (4, 3)):
        seed_bits_len = n + t - 1
        num_seeds = 1 << seed_bits_len
        num_inputs = 1 << n
        num_tags = 1 << t

        # Claim 2: For every nonzero D, T D is perfectly uniform over {0,1}^t
        for d in range(1, num_inputs):
            d_bits = [(d >> (n - 1 - j)) & 1 for j in range(n)]
            counts = [0] * num_tags
            for s in range(num_seeds):
                s_bits = [(s >> (seed_bits_len - 1 - k)) & 1 for k in range(seed_bits_len)]
                out_bits = toeplitz_hash_bits_reference(s_bits, d_bits, n, t)
                val = 0
                for b in out_bits:
                    val = (val << 1) | b
                counts[val] += 1
            assert all(c == num_seeds // num_tags for c in counts)

        # Claim 3 (on n=3, t=2): For every distinct X1, X2, (tag(X1), tag(X2)) is uniform
        if (n, t) == (3, 2):
            for x1 in range(num_inputs):
                x1_bits = [(x1 >> (n - 1 - j)) & 1 for j in range(n)]
                for x2 in range(num_inputs):
                    if x1 == x2:
                        continue
                    x2_bits = [(x2 >> (n - 1 - j)) & 1 for j in range(n)]
                    pair_counts = [0] * (num_tags * num_tags)
                    for s in range(num_seeds):
                        s_bits = [(s >> (seed_bits_len - 1 - k)) & 1 for k in range(seed_bits_len)]
                        h1_bits = toeplitz_hash_bits_reference(s_bits, x1_bits, n, t)
                        h2_bits = toeplitz_hash_bits_reference(s_bits, x2_bits, n, t)
                        h1 = (h1_bits[0] << 1) | h1_bits[1]
                        h2 = (h2_bits[0] << 1) | h2_bits[1]
                        for mask in range(num_tags):
                            pair_counts[((h1 ^ mask) << t) | (h2 ^ mask)] += 1
                    expected = (num_seeds * num_tags) // (num_tags * num_tags)
                    assert all(c == expected for c in pair_counts)


def test_C01_independent_java_vectors_mid_and_full_v1() -> None:
    """C01: Match Java-generated mid-size (n=24,t=16) and full v1 1,072-byte packet vectors."""
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    # Mid-size cross-byte-boundary vector (n=24, t=16)
    mv = data["mid_size_vector"]
    mid_seed = bytes.fromhex(mv["seed_hex"])
    mid_mask = bytes.fromhex(mv["mask_hex"])
    mid_x = bytes.fromhex(mv["x_hex"])
    expected_mid_tag = bytes.fromhex(mv["tag_hex"])

    assert compute_tag_reference(mid_seed, mid_mask, mid_x, n=24, t=16) == expected_mid_tag
    assert compute_tag_fast_generic(mid_seed, mid_mask, mid_x, n=24, t=16) == expected_mid_tag

    # Flipping ignored final bit of mid_seed (LSB of byte 4) leaves tag identical
    mid_seed_flipped = bytearray(mid_seed)
    mid_seed_flipped[-1] ^= 0x01
    assert compute_tag_fast_generic(bytes(mid_seed_flipped), mid_mask, mid_x, n=24, t=16) == expected_mid_tag

    # Full v1 1,072-byte packet vectors
    for vec in data["v1_packets"]:
        payload = bytes.fromhex(vec["payload_hex"])
        text = payload.decode("utf-8", errors="strict")
        frame = encode_plaintext_frame(text)
        assert frame == bytes.fromhex(vec["frame_hex"]), vec["name"]

        pad = bytes.fromhex(vec["pad_hex"])
        seed = bytes.fromhex(vec["seed_hex"])
        mask = bytes.fromhex(vec["mask_hex"])
        expected_tag = bytes.fromhex(vec["tag_hex"])
        expected_wire = bytes.fromhex(vec["wire_hex"])

        ciphertext = xor_exact(frame, pad)
        hdr = PacketHeader(
            direction=vec["direction"],
            epoch_id=bytes.fromhex(vec["epoch_id_hex"]),
            slot_index=vec["slot_index"],
        )
        wire = build_packet(hdr, ciphertext, expected_tag)
        assert wire == expected_wire, vec["name"]

        parsed = parse_packet(wire)
        # Verify BOTH fast int.bit_count() AND direct bit-matrix reference match Java vector
        assert compute_tag(seed, mask, parsed.auth_input) == expected_tag, vec["name"]
        assert compute_tag_reference(seed, mask, parsed.auth_input) == expected_tag, vec["name"]
        assert verify_tag(seed, mask, parsed.auth_input, parsed.tag), vec["name"]

        # Ignored final bit s[8575] (LSB of seed[1071]) changes nothing
        seed_flip_last = bytearray(seed)
        seed_flip_last[SEED_BYTES - 1] ^= 0x01
        assert compute_tag(bytes(seed_flip_last), mask, parsed.auth_input) == expected_tag

        # Decrypt and verify round-trip text
        recovered = parse_plaintext_frame(xor_exact(parsed.ciphertext, pad))
        assert recovered == text


def test_C03_bit_flips_in_header_ciphertext_tag_rejected() -> None:
    """C03: Selected single-bit flips across header, ciphertext, and tag fail verification."""
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    vec = data["v1_packets"][1]
    seed = bytes.fromhex(vec["seed_hex"])
    mask = bytes.fromhex(vec["mask_hex"])
    wire = bytes.fromhex(vec["wire_hex"])
    parsed = parse_packet(wire)

    # Flip bit in header (epoch_id byte), ciphertext (first & last byte), tag (first & last byte)
    for flip_offset in (10, 31, 32, 500, 1055):
        mutated = bytearray(parsed.auth_input)
        mutated[flip_offset] ^= 0x01
        assert not verify_tag(seed, mask, bytes(mutated), parsed.tag)

    for tag_offset in (0, 7, TAG_BYTES - 1):
        mutated_tag = bytearray(parsed.tag)
        mutated_tag[tag_offset] ^= 0x80
        assert not verify_tag(seed, mask, parsed.auth_input, bytes(mutated_tag))
