"""Masked binary Toeplitz MAC over GF(2) (SPECIFICATION.md Section 5.2).

Provides:
- Direct bit-matrix reference implementation (`toeplitz_hash_bits_reference` and
  `compute_tag_reference`) as the ground-truth oracle for arbitrary (n, t).
- Pure-Python arbitrary-precision integer bitwise implementation (`compute_tag`)
  matching the reference bit-for-bit for the v1 parameters (n=8448, t=128).
- Constant-time comparison verification via `hmac.compare_digest`.
"""

from __future__ import annotations

import hmac
from typing import Sequence

AUTH_INPUT_BYTES = 1056
AUTH_INPUT_BITS = AUTH_INPUT_BYTES * 8  # n = 8448
TAG_BYTES = 16
TAG_BITS = TAG_BYTES * 8  # t = 128
SEED_BITS_USED = AUTH_INPUT_BITS + TAG_BITS - 1  # 8575
SEED_BYTES = 1072  # ceil(8575 / 8) = 1072; last bit s[8575] ignored

# 256-entry byte bit-reversal LUT for MSB-first <-> LSB-first conversion
_REV_BYTE = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))


def bytes_to_bits_msb(data: bytes, bit_len: int | None = None) -> list[int]:
    """Expand bytes into MSB-first bit list (optionally truncated to bit_len)."""
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    if bit_len is not None:
        if bit_len > len(bits):
            raise ValueError(f"Need {bit_len} bits, only have {len(bits)}")
        return bits[:bit_len]
    return bits


def bits_msb_to_bytes(bits: Sequence[int]) -> bytes:
    """Pack an MSB-first bit sequence (length divisible by 8) into bytes."""
    if len(bits) % 8 != 0:
        raise ValueError(f"Bit length must be a multiple of 8, got {len(bits)}")
    out = bytearray(len(bits) // 8)
    for byte_idx in range(len(out)):
        acc = 0
        base = byte_idx * 8
        for k in range(8):
            bit = bits[base + k]
            if bit not in (0, 1):
                raise ValueError(f"Non-binary bit value: {bit!r}")
            acc = (acc << 1) | bit
        out[byte_idx] = acc
    return bytes(out)


def toeplitz_hash_bits_reference(
    seed_bits: Sequence[int],
    x_bits: Sequence[int],
    n: int,
    t: int,
) -> list[int]:
    """Direct GF(2) bit-matrix multiplication T X with T[i, j] = s[n - 1 + i - j]."""
    if len(x_bits) != n:
        raise ValueError(f"Expected {n} input bits, got {len(x_bits)}")
    if len(seed_bits) < n + t - 1:
        raise ValueError(f"Expected at least {n + t - 1} seed bits, got {len(seed_bits)}")
    out = [0] * t
    for i in range(t):
        acc = 0
        base = n - 1 + i
        for j in range(n):
            acc ^= seed_bits[base - j] & x_bits[j]
        out[i] = acc
    return out


def compute_tag_reference(
    seed: bytes,
    mask: bytes,
    auth_input: bytes,
    n: int = AUTH_INPUT_BITS,
    t: int = TAG_BITS,
) -> bytes:
    """Reference oracle computing T X XOR B via direct bit-matrix multiplication."""
    if n % 8 != 0 or t % 8 != 0:
        raise ValueError("n and t must be multiples of 8 for byte-level API")
    if len(auth_input) != n // 8:
        raise ValueError(f"auth_input must be {n // 8} bytes, got {len(auth_input)}")
    if len(mask) != t // 8:
        raise ValueError(f"mask must be {t // 8} bytes, got {len(mask)}")
    min_seed_bytes = (n + t - 1 + 7) // 8
    if len(seed) != min_seed_bytes:
        raise ValueError(f"seed must be {min_seed_bytes} bytes, got {len(seed)}")

    s_bits = bytes_to_bits_msb(seed, n + t - 1)
    x_bits = bytes_to_bits_msb(auth_input, n)
    b_bits = bytes_to_bits_msb(mask, t)
    tx_bits = toeplitz_hash_bits_reference(s_bits, x_bits, n, t)
    tag_bits = [tx_bits[i] ^ b_bits[i] for i in range(t)]
    return bits_msb_to_bytes(tag_bits)


def compute_tag_fast_generic(
    seed: bytes,
    mask: bytes,
    auth_input: bytes,
    n: int = AUTH_INPUT_BITS,
    t: int = TAG_BITS,
) -> bytes:
    """Pure-Python arbitrary-precision integer bitwise Toeplitz MAC (AM-43).

    Derivation:
      Row i computes XOR_{j=0}^{n-1} s[n - 1 + i - j] * X[j]
                  = XOR_{k=0}^{n-1} s[i + k] * X[n - 1 - k].
      Let S_used hold bits s[0..n+t-2] MSB-first (dropping any trailing ignored
      bits from the final seed byte), and let X_rev hold bits X[n-1..0] MSB-first
      (the full bit-reversal of auth_input). Then the slice s[i..i+n-1] aligned
      with X_rev is ((S_used >> (t - 1 - i)) & X_rev), and its GF(2) dot product
      is simply .bit_count() & 1.
    """
    if n % 8 != 0 or t % 8 != 0:
        raise ValueError("n and t must be multiples of 8")
    if len(auth_input) != n // 8:
        raise ValueError(f"auth_input must be {n // 8} bytes, got {len(auth_input)}")
    if len(mask) != t // 8:
        raise ValueError(f"mask must be {t // 8} bytes, got {len(mask)}")
    min_seed_bytes = (n + t - 1 + 7) // 8
    if len(seed) != min_seed_bytes:
        raise ValueError(f"seed must be {min_seed_bytes} bytes, got {len(seed)}")

    unused_tail_bits = min_seed_bytes * 8 - (n + t - 1)
    s_used = int.from_bytes(seed, "big") >> unused_tail_bits
    x_rev_bytes = auth_input.translate(_REV_BYTE)[::-1]
    x_rev = int.from_bytes(x_rev_bytes, "big")

    tag_int = 0
    for i in range(t):
        bit = ((s_used >> (t - 1 - i)) & x_rev).bit_count() & 1
        tag_int = (tag_int << 1) | bit

    tag_int ^= int.from_bytes(mask, "big")
    return tag_int.to_bytes(t // 8, "big")


def compute_tag(seed: bytes, mask: bytes, auth_input: bytes) -> bytes:
    """Compute v1 16-byte masked Toeplitz tag (n=8448, t=128)."""
    return compute_tag_fast_generic(
        seed=seed,
        mask=mask,
        auth_input=auth_input,
        n=AUTH_INPUT_BITS,
        t=TAG_BITS,
    )


def verify_tag(seed: bytes, mask: bytes, auth_input: bytes, received_tag: bytes) -> bool:
    """Recompute tag and compare via standard-library constant-time comparison."""
    if not isinstance(received_tag, (bytes, bytearray)) or len(received_tag) != TAG_BYTES:
        return False
    expected = compute_tag(seed, mask, auth_input)
    return hmac.compare_digest(expected, bytes(received_tag))
