"""Hypothesis property-based tests for Phase 2 primitives."""

from __future__ import annotations

from hypothesis import given, settings, strategies as st

from entropy_ledger.authentication import (
    AUTH_INPUT_BYTES,
    SEED_BYTES,
    TAG_BYTES,
    compute_tag,
    compute_tag_fast_generic,
    compute_tag_reference,
)
from entropy_ledger.framing import (
    MAX_PAYLOAD_LEN,
    encode_plaintext_frame,
    parse_plaintext_frame,
)
from entropy_ledger.otp import xor_exact


@given(
    st.text(
        alphabet=st.characters(blacklist_categories=("Cs",)),
        max_size=300,
    )
)
@settings(max_examples=100)
def test_plaintext_frame_roundtrip_property(text: str) -> None:
    if len(text.encode("utf-8")) > MAX_PAYLOAD_LEN:
        return
    frame = encode_plaintext_frame(text)
    assert parse_plaintext_frame(frame) == text


@given(st.binary(min_size=0, max_size=256), st.binary(min_size=0, max_size=256))
def test_otp_xor_involution_property(a: bytes, b: bytes) -> None:
    n = min(len(a), len(b))
    a_n, b_n = a[:n], b[:n]
    assert xor_exact(xor_exact(a_n, b_n), b_n) == a_n


@given(
    st.binary(min_size=5, max_size=5),
    st.binary(min_size=2, max_size=2),
    st.binary(min_size=3, max_size=3),
)
@settings(max_examples=100)
def test_fast_matches_reference_mid_size_property(seed: bytes, mask: bytes, x: bytes) -> None:
    assert compute_tag_fast_generic(seed, mask, x, n=24, t=16) == compute_tag_reference(
        seed, mask, x, n=24, t=16
    )


@given(
    st.binary(min_size=SEED_BYTES, max_size=SEED_BYTES),
    st.binary(min_size=TAG_BYTES, max_size=TAG_BYTES),
    st.binary(min_size=AUTH_INPUT_BYTES, max_size=AUTH_INPUT_BYTES),
)
@settings(max_examples=5, deadline=None)
def test_fast_matches_reference_full_v1_property(seed: bytes, mask: bytes, x: bytes) -> None:
    assert compute_tag(seed, mask, x) == compute_tag_reference(seed, mask, x)
