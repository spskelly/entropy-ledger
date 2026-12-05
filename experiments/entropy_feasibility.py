"""Phase 5 physical-entropy extractor feasibility benchmarks and negative control.

Measures pure-Python seeded binary Toeplitz strong extraction throughput (via the
Leftover Hash Lemma) and demonstrates the TR-08 identical-block negative control.
Uses synthetic test bytes only; makes NO RESEARCH security claim.
"""

from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

from entropy_ledger.authentication import compute_tag_fast_generic
from entropy_ledger.provisioning import SLOT_SECRET_BYTES


def toeplitz_extract_block(seed_bytes: bytes, raw_block: bytes, out_bits: int = 256) -> bytes:
    """Seeded binary Toeplitz strong extractor: raw_block (m bits) -> out_bits bits."""
    n = len(raw_block) * 8
    zero_mask = b"\x00" * (out_bits // 8)
    return compute_tag_fast_generic(seed_bytes, zero_mask, raw_block, n=n, t=out_bits)


def main() -> int:
    # Parameters for conservative h = 0.5 min-entropy/bit -> target delta <= 2^-80 at N = 10^6 slots/dir
    # Output block l = 256 bits; surplus needed >= 212 bits -> k_min = 468 bits -> m = 936 bits (117 bytes)
    out_bits = 256
    raw_bytes = 117  # m = 936 bits
    m_bits = raw_bytes * 8
    seed_bytes_len = (m_bits + out_bits - 1 + 7) // 8  # ceil(1191 / 8) = 149 bytes

    seed = os.urandom(seed_bytes_len)

    # 1. Negative control (TR-08 / SECURITY_ARGUMENT Claim 7):
    # Reusing one seed across identical raw blocks produces identical outputs (pad reuse)!
    repeated_raw = os.urandom(raw_bytes)
    out_a = toeplitz_extract_block(seed, repeated_raw, out_bits=out_bits)
    out_b = toeplitz_extract_block(seed, repeated_raw, out_bits=out_bits)
    assert out_a == out_b, "Expected identical outputs on identical raw blocks with reused seed"

    # 2. Measure extraction throughput on 500 independent synthetic blocks (16 KB output)
    num_blocks = 500
    raw_samples = [os.urandom(raw_bytes) for _ in range(num_blocks)]
    t0 = time.perf_counter()
    for blk in raw_samples:
        _ = toeplitz_extract_block(seed, blk, out_bits=out_bits)
    elapsed_s = time.perf_counter() - t0
    out_bytes_total = num_blocks * (out_bits // 8)
    python_extract_mbps = (out_bytes_total * 8 / 1e6) / elapsed_s

    # 3. Compute exact provisioning time & storage budgets for N = 10^4, 10^5, 10^6 slots/dir
    #    at conservative physical raw rate h = 0.5 (ratio 117/32 = 3.65625 raw bytes per output byte)
    raw_ratio = raw_bytes / (out_bits // 8)
    table = []
    for n_slots in (10_000, 100_000, 1_000_000):
        vault_bytes = 2 * n_slots * SLOT_SECRET_BYTES  # Both directions
        raw_needed_bytes = int(math.ceil(vault_bytes * raw_ratio))
        blocks_needed = int(math.ceil((vault_bytes * 8) / out_bits))
        # Per-block LHL error with k_min=468, l=256: 0.5 * 2^(-(468-256)/2) = 2^-107
        per_block_eps_exp = -107.0
        vault_delta_exp = math.log2(blocks_needed) + per_block_eps_exp
        table.append(
            {
                "slots_per_dir": n_slots,
                "vault_gb_decimal": round(vault_bytes / 1e9, 4),
                "raw_physical_gb_decimal": round(raw_needed_bytes / 1e9, 4),
                "extraction_blocks": blocks_needed,
                "vault_delta_upper_exp": round(vault_delta_exp, 2),
                "time_at_1mbps_raw_hours": round((raw_needed_bytes * 8 / 1e6) / 3600.0, 2),
                "time_at_10mbps_raw_hours": round((raw_needed_bytes * 8 / 10e6) / 3600.0, 2),
                "time_at_100mbps_raw_minutes": round((raw_needed_bytes * 8 / 100e6) / 60.0, 2),
            }
        )

    out = {
        "extractor": "Seeded binary Toeplitz strong extractor (Leftover Hash Lemma)",
        "out_bits_per_block": out_bits,
        "raw_bytes_per_block": raw_bytes,
        "assumed_min_entropy_per_raw_bit": 0.5,
        "raw_to_output_ratio": round(raw_ratio, 4),
        "seed_bytes_once": seed_bytes_len,
        "measured_python_extract_mbps": round(python_extract_mbps, 3),
        "negative_control_identical_blocks_equal": True,
        "sizing_table": table,
    }
    print(json.dumps(out, indent=2))
    out_path = Path(__file__).resolve().parents[1] / "evidence" / "phase5_entropy_feasibility.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
