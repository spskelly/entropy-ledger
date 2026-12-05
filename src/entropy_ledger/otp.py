"""Exact-length one-time pad XOR primitive (SPECIFICATION.md Section 5.2)."""

from __future__ import annotations


def xor_exact(left: bytes, right: bytes) -> bytes:
    """Return left XOR right; refuses unequal lengths or non-bytes inputs."""
    if not isinstance(left, (bytes, bytearray)) or not isinstance(right, (bytes, bytearray)):
        raise TypeError("xor_exact requires bytes inputs")
    if len(left) != len(right):
        raise ValueError(f"xor_exact length mismatch: {len(left)} != {len(right)}")
    n = len(left)
    if n == 0:
        return b""
    val = int.from_bytes(left, "big") ^ int.from_bytes(right, "big")
    return val.to_bytes(n, "big")
