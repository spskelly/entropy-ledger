# Entropy Ledger: Phase 4 Experiment & Durability Report

**Specification:** `SPECIFICATION.md` v0.3-draft | **Profile:** TEST (synthetic vaults only; zero secret-derived values published) | **Preregistration SHA-256:** `c2343b9a366bbca07ef0c86a2a316c60350c1dda3084070fad268ef1bddc9f99`

**Environment:** Python 3.12.9, SQLite 3.47.1, `Windows-10-10.0.19045-SP0`.

**Total runs:** 180 (12 scenarios × 10 fixed + 5 holdout seeds, 200 actions/run) | **Invariant violations:** **0**.

## 1. Hostile-Network & Crash-Boundary Sweep Summary (100-byte payload, `R = 8`)

| Scenario | Runs | Burned Slots | Abandoned | Accepted | Locked | Violations | Median Secret Bytes / Accepted Payload Byte | Median Send p50 (ms) | Median Recv p50 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `clean` | 15 | 1389 | 0 | 1389 | 0 | 0 | 21.12 | 2.447 | 0.027 |
| `drop_10` | 15 | 1389 | 0 | 1324 | 0 | 0 | 22.02 | 2.432 | 0.589 |
| `drop_30` | 15 | 1389 | 0 | 1178 | 0 | 0 | 24.69 | 2.411 | 1.053 |
| `drop_60` | 15 | 1389 | 0 | 850 | 0 | 0 | 33.94 | 2.416 | 1.688 |
| `drop_100` | 15 | 1389 | 0 | 0 | 0 | 0 | ∞ (0 delivered) | 2.402 | 0.0 |
| `burst_loss` | 15 | 1389 | 0 | 1106 | 0 | 0 | 26.63 | 2.416 | 0.616 |
| `duplication` | 15 | 1389 | 0 | 1389 | 0 | 0 | 21.12 | 2.452 | 0.024 |
| `reorder` | 15 | 1389 | 0 | 1389 | 0 | 0 | 21.12 | 2.436 | 0.029 |
| `prolonged_partition` | 15 | 1389 | 0 | 859 | 0 | 0 | 34.85 | 2.4 | 0.027 |
| `targeted_injection` | 15 | 1389 | 0 | 761 | 641 | 0 | 39.28 | 2.425 | 0.971 |
| `crash_boundaries` | 15 | 1389 | 503 | 869 | 0 | 0 | 33.72 | 2.42 | 0.027 |
| `concurrent_allocation` | 15 | 900 | 0 | 887 | 0 | 0 | 21.48 | 78.435 | 0.0 |

## 2. `R = 8` vs `R = 256` Comparison (`DECISION_LOG.md` D-05)

Fixed attacker budget: 10 bad-tag packets injected into each of 20 upcoming slots (200 total junk packets), followed by Alice sending genuine messages for those 20 slots; plus separate timing to lock 1 full slot.

| R | 20-Slot Attack Cost (ms) | Avg ms / Junk Pkt | Time to Lock 1 Slot (ms) | Total Vault MAC Reads | Slots Locked (of 20) | Useful Delivered (of 20) |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 360.16 | 1.801 | 19.44 | 168 | 20/20 | 0/20 |
| 256 | 534.63 | 2.673 | 569.05 | 476 | 0/20 | 20/20 |

## 3. Tier-2 Storage Fault-Injection Evidence (`tests/recovery/test_tier2_fault_injection.py`)

- **Deterministic fault layer (`simulator/crash.py`):** separates volatile OS/drive cache from stable flushed storage and discards unsynced writes on simulated power loss.
- **Verified across all five Tier-2 boundaries:**
  1. Sender burn (`R11` pass under WAL+FULL; `R12` negative control with `synchronous=OFF` loses committed burn and reuses slot 0).
  2. Receiver attempt reservation (`R16` pass under DELETE+EXTRA; `R19` negative control loses reservation and exceeds `R`).
  3. Receiver inbox-and-terminal commit (`R17` pass; `R19` negative control loses acceptance and accepts genuine replay twice).
  4. Epoch retirement & tombstone (`R18` pass; `R19` negative control loses retirement and reactivates epoch).
  5. Vault package `fsync(file)` + `rename` + `fsync(dir)` prior to SQLite `ACTIVE` commit (`P03` pass; no-fsync negative control loses vault file while SQLite `ACTIVE` survives, caught at startup).
  6. Unsafe secondary write connection (`R21` negative control loses burn while primary connection pragmas still read valid).
- **Limitation (per `SPECIFICATION.md` 7.3):** deterministic software fault injection validates the application's flush discipline, not physical disk firmware. Whole-VM hypervisor hard-stop tests remain separate external integration evidence for a named Proxmox/disk stack.
