"""Unit tests for TEST provisioning, package validation, P01/P02, and log audit (Phase 2)."""

from __future__ import annotations

from pathlib import Path
import pytest

from entropy_ledger.authentication import compute_tag, verify_tag
from entropy_ledger.framing import (
    DIR_A_TO_B,
    PacketHeader,
    build_packet,
    encode_plaintext_frame,
    parse_plaintext_frame,
)
from entropy_ledger.otp import xor_exact
from entropy_ledger.provisioning import (
    PAD_BYTES,
    PROFILE_RESEARCH,
    ROLE_A,
    ROLE_B,
    SLOT_SECRET_BYTES,
    ProvisioningError,
    parse_and_validate_package_bytes,
    provision_test_pair,
    validate_package_file,
)
from entropy_ledger.vault import VaultAccessError, VaultReader


def test_provision_valid_pair_and_slot_read(tmp_path: Path) -> None:
    pair = provision_test_pair(tmp_path, slots=4)
    assert pair.alice_path.is_file()
    assert pair.bob_path.is_file()
    assert pair.alice_manifest.epoch_id == pair.bob_manifest.epoch_id
    assert pair.alice_manifest.slots == 4
    assert pair.alice_manifest.role == ROLE_A
    assert pair.bob_manifest.role == ROLE_B
    assert pair.alice_manifest.package_binding_id != pair.bob_manifest.package_binding_id

    va = VaultReader(pair.alice_path, expected_role=ROLE_A)
    vb = VaultReader(pair.bob_path, expected_role=ROLE_B)
    for d in (0, 1):
        for i in range(4):
            sa = va.read_slot(d, i)
            sb = vb.read_slot(d, i)
            assert sa == sb
    assert va.read_count == 8
    assert vb.read_count == 8

    with pytest.raises(VaultAccessError):
        va.read_slot(0, 4)
    with pytest.raises(VaultAccessError):
        va.read_slot(2, 0)
    va.close()
    with pytest.raises(VaultAccessError):
        va.read_slot(0, 0)


def test_P02_invalid_provisioning_and_role_and_size_checks(tmp_path: Path) -> None:
    # N = 0 and N = 2^63 refused
    with pytest.raises(ProvisioningError, match="slots"):
        provision_test_pair(tmp_path, slots=0)
    with pytest.raises(ProvisioningError, match="slots"):
        provision_test_pair(tmp_path, slots=1 << 63)

    # RESEARCH profile refused
    with pytest.raises(ProvisioningError, match="RESEARCH"):
        provision_test_pair(tmp_path, slots=1, profile=PROFILE_RESEARCH)

    # N = 1 accepted
    pair = provision_test_pair(tmp_path / "n1", slots=1)

    # Role mismatch refused against local endpoint role (D-26)
    with pytest.raises(ProvisioningError, match="Role mismatch"):
        validate_package_file(pair.alice_path, expected_role=ROLE_B)
    with pytest.raises(ProvisioningError, match="Role mismatch"):
        validate_package_file(pair.bob_path, expected_role=ROLE_A)

    # Truncated and extra-byte packages refused
    raw = pair.alice_path.read_bytes()
    with pytest.raises(ProvisioningError, match="size mismatch|truncated"):
        parse_and_validate_package_bytes(raw[:-1], expected_role=ROLE_A)
    with pytest.raises(ProvisioningError, match="size mismatch"):
        parse_and_validate_package_bytes(raw + b"\x00", expected_role=ROLE_A)


def test_P01_single_bit_corruption_in_P_S_B_and_pad_bypass_negative_control(tmp_path: Path) -> None:
    """P01: 1-bit flip in P, S, or B refused at import; bypassed pad flip changes 'A' -> '@' silently."""
    pair = provision_test_pair(tmp_path, slots=2)
    bob_raw = pair.bob_path.read_bytes()
    _, data_offset, _ = parse_and_validate_package_bytes(bob_raw, expected_role=ROLE_B)

    # Slot 0 of direction 0 (A->B): byte 3 of P aligns with first payload byte of plaintext frame!
    pad_byte3_offset = data_offset + 3  # flipping bit 0 (0x01) changes 'A' (0x41) -> '@' (0x40)
    seed_byte0_offset = data_offset + PAD_BYTES
    mask_byte0_offset = data_offset + PAD_BYTES + 1072

    for label, offset in (("P", pad_byte3_offset), ("S", seed_byte0_offset), ("B", mask_byte0_offset)):
        corrupted = bytearray(bob_raw)
        corrupted[offset] ^= 0x01
        corrupt_path = tmp_path / f"bob_corrupt_{label}.vault"
        corrupt_path.write_bytes(bytes(corrupted))
        with pytest.raises(ProvisioningError, match="integrity check failed"):
            validate_package_file(corrupt_path, expected_role=ROLE_B)

    # Negative control: bypass integrity check on frame-preserving P flip ('A' -> '@')
    corrupt_p_path = tmp_path / "bob_corrupt_P.vault"
    va = VaultReader(pair.alice_path, expected_role=ROLE_A)
    vb_bypass = VaultReader(corrupt_p_path, expected_role=ROLE_B, bypass_integrity_check=True)

    sa = va.read_slot(DIR_A_TO_B, 0)
    sb = vb_bypass.read_slot(DIR_A_TO_B, 0)

    frame_sent = encode_plaintext_frame("A")
    ct = xor_exact(frame_sent, sa.pad)
    hdr = PacketHeader(direction=DIR_A_TO_B, epoch_id=pair.epoch_id, slot_index=0)
    auth_in = build_packet(hdr, ct, b"\x00" * 16)[:1056]
    tag = compute_tag(sa.seed, sa.mask, auth_in)

    # Receiver MAC check PASSES despite corrupted pad, and decrypts to altered valid frame '@'
    assert verify_tag(sb.seed, sb.mask, auth_in, tag)
    recovered_text = parse_plaintext_frame(xor_exact(ct, sb.pad))
    assert recovered_text == "@"


def test_secret_bytes_and_digests_never_leak_into_repr_manifest_or_errors(tmp_path: Path) -> None:
    """Phase 2 log audit: synthetic sentinel secret never appears in repr, manifest, or exceptions."""
    sentinel = b"SYNTH_SECRET_SENTINEL_99887766AA"
    sentinel_hex = sentinel.hex()

    def det_entropy(n: int) -> bytes:
        reps = (n // len(sentinel)) + 1
        return (sentinel * reps)[:n]

    pair = provision_test_pair(tmp_path, slots=2, entropy_fn=det_entropy)
    reader = VaultReader(pair.alice_path, expected_role=ROLE_A)
    secrets = reader.read_slot(0, 0)

    public_artifacts = [
        repr(secrets),
        repr(reader),
        repr(pair.alice_manifest),
        str(pair.alice_manifest.to_public_dict()),
    ]

    # Trigger various error paths and collect exception text
    for bad_call in (
        lambda: reader.read_slot(0, 99),
        lambda: validate_package_file(pair.alice_path, expected_role=ROLE_B),
    ):
        try:
            bad_call()
        except Exception as exc:
            public_artifacts.append(str(exc))

    # Corrupt secret byte and capture error message
    raw = bytearray(pair.alice_path.read_bytes())
    raw[-1] ^= 0xFF
    bad_path = tmp_path / "corrupt.vault"
    bad_path.write_bytes(bytes(raw))
    try:
        validate_package_file(bad_path, expected_role=ROLE_A)
    except Exception as exc:
        public_artifacts.append(str(exc))

    combined = "\n".join(public_artifacts)
    assert sentinel.decode("ascii") not in combined
    assert sentinel_hex not in combined
