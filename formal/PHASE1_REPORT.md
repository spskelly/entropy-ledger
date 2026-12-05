# Entropy Ledger: Phase 1 Formal Verification Report

**Date:** 2026-12-05 | **Specification basis:** `SPECIFICATION.md` v0.3-draft (tag `v0.3-draft-freeze`, commit `8d7d45a`) | **Branch:** `phase-1-formal-model` | **Profile:** TEST-only modeling under `DECISION_LOG.md` D-20

## 1. Environment and Reproducibility

- **Model checker:** TLC2 Version 2.19 of 08 August 2024 (`rev: 5a47802`), from official `tlaplus/tlaplus` release `v1.7.4` (`tla2tools.jar`, SHA-256 `936A262061C914694DFD669A543BE24573C45D5AA0FF20A8B96B23D01E050E88`).
- **Runtime:** Eclipse Adoptium OpenJDK 21.0.4+7 (64-Bit Server VM, Windows 10 amd64, 16 workers).
- **Model file:** `formal/Protocol.tla`
- **Reproduce all 40 checks:**
  ```powershell
  powershell -NoProfile -NonInteractive -File formal/run_all_checks.ps1
  ```
  Expected runtime: ~50 seconds. Expected summary: `Total checks run: 40 | Passed as expected: 40 | Broken: 0`, exit code `0`.

## 2. Baseline Configurations (All Passed, 0 Errors)

All baseline configurations set every `MUT_*` mutation constant to `FALSE` and verify the complete classified property suite from `SPECIFICATION.md` v0.3-draft Section 9:
- **State invariants:** `Inv_S4`, `Inv_S5a`, `Inv_S6`, `Inv_UniqueLegitEmit`, `Inv_UninterruptedSafety`
- **Step properties:** `Prop_S2`, `Prop_S3`, `Prop_S5b`, `Prop_S5c`, `Prop_S7`, `Prop_S8`, `Prop_S9`
- **Unrewound history invariants:** `Inv_S1`, `Inv_H1`, `Inv_H2`, `Inv_H3`

| Config | Bounds | Lifecycle & Adversary | Distinct States | Depth | Wall Time | Result |
|---|---|---|---:|---:|---:|---|
| `formal/Protocol.cfg` | 1 epoch, 1 dir, 2 slots, `R=2`, 2 payloads, `MAX_RX_CRASHES=2` | Full `ABSENT/STAGED/ACTIVE/RETIRED` + `AdversaryInject` + crashes + uncertain burns + failed seals | 373,337 | 31 | 5.61s | **PASS (0 errors)** |
| `formal/Protocol_TwoDir.cfg` | 1 epoch, **2 dirs (`{0,1}`)**, 1 slot/dir, `R=2`, 1 payload, `MAX_RX_CRASHES=2` | Full lifecycle + `AdversaryInject` + bidirectional crashes/retirement | 215,672 | 31 | 4.11s | **PASS (0 errors)** |
| `formal/Protocol_TwoEpoch.cfg` | **2 epochs (`{"E1","E2"}`)**, 1 dir, 1 slot/epoch, `R=1`, 1 payload, `MAX_RX_CRASHES=1` | Full lifecycle + `AdversaryInject` + independent multi-epoch retirement | 381,140 | 31 | 6.69s | **PASS (0 errors)** |
| `formal/Protocol_Liveness_R1.cfg` | 1 epoch, 1 dir, 2 slots, **`R=1`**, `MAX_RX_CRASHES=0` | `FairSpec`, `Prop_LivenessNoLock`, clean channel | 215 | 18 | 1.14s | **PASS (0 errors)** |
| `formal/Protocol_Liveness_R2.cfg` | 1 epoch, 1 dir, 1 slot, **`R=2`**, `MAX_RX_CRASHES=1` | `FairSpec`, `Prop_LivenessNoLock`, clean channel with up to 1 receive crash | 37 | 13 | 0.92s | **PASS (0 errors)** |

## 3. Negative, Oracle, and Redundancy Controls (All 35 Sub-Checks Verified)

Every negative control was executed twice in `formal/run_all_checks.ps1`: once checking that the named `Must fail` property fails (saving the exact TLC counterexample under `formal/counterexamples/`), and once checking that the named `Must keep passing` properties hold exhaustively in the same mutated model.

| Control | Category | Must Fail (Saved Trace) | Must Keep Passing | Distinct (Fail / Keep) | Result |
|---|---|---|---|---|---|
| `01_sender_rollback` | Design control | `Inv_S1` (`01_sender_rollback.txt`) | `Prop_S2` | 193 / 467 | **OK** |
| `02a_receiver_rollback_H1` | Design control | `Inv_H1` without `Prop_S5b` (`02a_receiver_rollback_H1.txt`) | `Inv_S4`, `Inv_S5a` | 413 / 663 | **OK** |
| `02b_receiver_rollback_H2` | Design control | `Inv_H2` without `Prop_S5b` (`02b_receiver_rollback_H2.txt`) | `Inv_S4`, `Inv_S5a` | 2,109 / 4,811 | **OK** |
| `03_no_terminal_discard` | Design control | `Inv_H3` (`03_no_terminal_discard.txt`) | `Inv_S4`, `Inv_H1`, `Inv_S5a` | 46 / 59 | **OK** |
| `04a/b_oracle_no_discard_no_uniq` | Oracle check (not design control) | `Inv_S4`, `Inv_H1` (`04a_*.txt`, `04b_*.txt`) | `Inv_S5a` | 56 / 59 | **OK** |
| `05_redundancy_no_inbox_unique` | Redundancy check | *(none)* | All safety/history properties | — / 344 | **OK** |
| `06_emit_before_commit` | Design control | `Prop_S2` (`06_emit_before_commit.txt`) | `Inv_S1` | 25 / 72 | **OK** |
| `07_construct_before_burn` | Design control | `Inv_S1` (`07_construct_before_burn.txt`) | `Prop_S2` | 31 / 54 | **OK** |
| `08_verify_before_reserve` | Design control | `Prop_S5c` (`08_verify_before_reserve.txt`) | `Inv_S5a` | 158 / 476 | **OK** |
| `09_reclaim_interrupted_res` | Design control | `Prop_S5c` (`09_reclaim_interrupted_res.txt`) | `Inv_S5a` | 179 / 389 | **OK** |
| `10_reuse_construct_auth` | Design control | `Inv_S1` (`10_reuse_construct_auth.txt`) | `Prop_S2` | 6 / 8 | **OK** |
| `11_nonatomic_alloc` | Design control | `Inv_S1` (`11_nonatomic_alloc.txt`) | `Prop_S2` | 64 / 85 | **OK** |
| `12_cloned_sender` | Design control | `Inv_S1` (`12_cloned_sender.txt`) | `Prop_S3` | 43 / 64 | **OK** |
| `13_single_tx_sender` | Design control | `Inv_S1` (`13_single_tx_sender.txt`) | `Prop_S2` | 31 / 54 | **OK** |
| `14_lost_burn` | Design control | `Inv_S1` (`14_lost_burn.txt`) | `Prop_S2` | 30 / 53 | **OK** |
| `15_lost_reservation` | Design control | `Inv_H2` without `Prop_S5b` (`15_lost_reservation.txt`) | `Inv_S5a` | 279 / 315 | **OK** |
| `16_unbounded_rx_crashes` | Design control | `Prop_LivenessNoLock` (`16_unbounded_rx_crashes.txt`) | All safety/history properties | 25 / 25 | **OK** |

### Counterexample Explanations

1. **Sender rollback (`01_sender_rollback.txt`):** The sender snapshots its initial `FREE` state (`MutTakeTxSnap`), burns, constructs, and seals slot 0, then restores the snapshot (`MutRestoreTxSnap`), returning durable `txState` to `FREE` while leaving the unrewound ghost history intact. Burning and constructing slot 0 a second time pushes `histConstructions` to `2`, violating `Inv_S1`. Because every `SenderTransmit` still emits only the current committed `outbox` value, step property `Prop_S2` keeps passing.
2. **Receiver rollback — repeated acceptance (`02a_receiver_rollback_H1.txt`):** The receiver snapshots its initial `OPEN` state (`MutTakeRxSnap`), receives the genuine packet, checks its MAC, and commits acceptance (`histAccepts = 1`, `inboxCount = 1`). Restoring the snapshot resets `rxState` to `OPEN` and `inboxCount` to `0`, after which replaying the genuine packet causes a second acceptance (`histAccepts = 2`), violating `Inv_H1`. Current-state invariants `Inv_S4` (`inboxCount <= 1`) and `Inv_S5a` (`rxAttempts <= R`) remain satisfied, confirming why unrewound ghost histories are necessary.
3. **Receiver rollback — attempt budget exceeded (`02b_receiver_rollback_H2.txt`):** Under `R = 2`, the adversary injects a forged packet; the receiver performs check 1, snapshots at `rxAttempts = 1`, performs check 2 (`histMacChecks = 2`), then rolls back to `rxAttempts = 1` and performs a 3rd lifetime MAC check (`histMacChecks = 3 > R`), violating `Inv_H2` while `Inv_S4` and `Inv_S5a` continue passing.
4. **Terminal discard removed (`03_no_terminal_discard.txt`):** With `MUT_NO_TERMINAL_DISCARD = TRUE` and inbox uniqueness kept, the receiver accepts the genuine packet (`rxState = ACCEPTED`, `histEverTerminal = TRUE`) on attempt 1, then reserves attempt 2 on the already-terminal slot and runs a second MAC check, setting `histPostTerminalCheck = TRUE` and violating `Inv_H3`, while inbox uniqueness preserves `Inv_S4` and `Inv_H1`.
5. **Oracle liveness check — terminal discard and inbox uniqueness both removed (`04a_*.txt`, `04b_*.txt`):** Removing both protections lets the second check on the `ACCEPTED` slot insert a duplicate row into the bag-modeled inbox (`inboxCount = 2`, `histAccepts = 2`), proving that both `Inv_S4` and `Inv_H1` are capable of failing. This is an oracle check, not a design control.
6. **Redundancy check — inbox uniqueness removed alone (`05_redundancy_no_inbox_unique`):** With terminal discard intact, removing only the DB uniqueness check produces zero violations across all 344 distinct states, confirming the deliberate redundancy between terminal-state discard and DB uniqueness.
7. **Emit before outbox commit (`06_emit_before_commit.txt`):** After burning and constructing slot 0, the mutated sender executes `MutEmitBeforeCommit` before `SenderSeal`, transmitting a packet while `outbox[s] = NoPkt` and immediately violating `Prop_S2` while `Inv_S1` holds.
8. **Construct before burn commit (`07_construct_before_burn.txt`):** The mutated sender constructs slot 0 while `txState = FREE` (`MutConstructBeforeBurn`), crashes (`EndpointCrash`), and later burns and constructs slot 0 legitimately, producing two constructions for one slot and violating `Inv_S1` while `Prop_S2` holds.
9. **Verification before reservation (`08_verify_before_reserve.txt`):** On an injected packet, `MutVerifyBeforeReserve` increments `histMacChecks` while `liveRx[s].phase = "NONE"` (no committed reservation authority), immediately violating `Prop_S5c` while `Inv_S5a` holds.
10. **Reclaim interrupted reservation (`09_reclaim_interrupted_res.txt`):** The receiver reserves attempt 1 on an injected packet, crashes before checking (`EndpointCrash`, clearing `liveRx`), and then executes `MutReclaimInterruptedRes` without a fresh reservation. Even though `histMacChecks <= rxAttempts` holds numerically, `Prop_S5c` catches the violation because `liveRx[s].phase` is `"NONE"`, proving our per-operation authority check catches interrupted-attempt reclamation.
11. **Construction authority not consumed (`10_reuse_construct_auth.txt`):** Leaving `liveTx[s].phase = "AUTH"` after `SenderConstruct` lets the sender invoke `SenderConstruct` a second time on the same burned slot (`histConstructions = 2`), violating `Inv_S1` while `Prop_S2` holds.
12. **Non-atomic allocation (`11_nonatomic_alloc.txt`):** A second sender operation reads `FREE` (`MutNonAtomicRead`), the first operation burns slot 0 (`SenderBurn`), the second unconditionally writes and constructs (`MutNonAtomicWriteAndConstruct`), and the first constructs (`SenderConstruct`), producing two constructions (`Inv_S1` violated) while `Prop_S2` holds.
13. **Cloned sender ledger (`12_cloned_sender.txt`):** The primary sender burns slot 0, a cloned sender instance independently allocates and constructs slot 0 (`MutClonedSenderConstruct`), and the primary constructs slot 0 (`SenderConstruct`), violating `Inv_S1` while per-instance monotonicity (`Prop_S3`) keeps passing.
14. **Single-transaction sender (`13_single_tx_sender.txt`):** Constructing in memory before any durable commit (`MutSingleTxConstruct`) followed by `EndpointCrash` leaves `txState = FREE`; the subsequent send burns and constructs slot 0 a second time, violating `Inv_S1` while `Prop_S2` holds.
15. **Lost committed burn (`14_lost_burn.txt`):** After a committed burn and construction, `MutLostBurn` models a Tier-2 durability failure reverting `BURNED -> FREE`, allowing a subsequent burn and construction of slot 0 (`Inv_S1` violated) while `Prop_S2` holds.
16. **Lost committed reservation (`15_lost_reservation.txt`):** Under `R = 1`, the receiver reserves attempt 1 and runs check 1 (`histMacChecks = 1`), crashes, loses the durable attempt increment via `MutLostReservation` (`rxAttempts` returns to `0`), and then reserves and runs a 2nd MAC check (`histMacChecks = 2 > R`), violating `Inv_H2` (run without `Prop_S5b`) while `Inv_S5a` holds.
17. **Unbounded receive crashes (`16_unbounded_rx_crashes.txt`):** With `R = 1`, zero adversary injections, and `MUT_UNBOUNDED_RX_CRASHES = TRUE`, the genuine packet is sealed and transmitted, the receiver reserves attempt 1 and crashes before acceptance (`EndpointCrash`), recovery locks the slot (`ReceiverLockExhausted`), and the behavior stutters with `inboxCount = 0` forever—violating `Prop_LivenessNoLock` with zero adversary actions while all safety properties pass.

## 4. Explicit Model Limits

1. **Finite small bounds:** TLC exhaustively checked small domains (1–2 epochs, 1–2 directions, 1–2 slots per direction, `R = 1..2`, 1–2 payloads). Bounded model checking provides strong structural evidence, not a general unbounded proof.
2. **Ideal-MAC cryptographic abstraction:** Tag verification is abstracted as exact equality against the committed `outbox` value (which relies on `S2`, no wire emission before outbox commit). Mathematical forgery probability (`Q / 2^128 + delta`) and non-ideal entropy composition are bounded separately in `SECURITY_ARGUMENT.md` and are not proved by TLC.
3. **Atomic commit assumption:** Durable SQLite transactions are modeled as atomic state transitions. Refinement from Python + SQLite + local filesystem to this atomic abstraction is verified separately in Phases 3 (Tier-1 subprocess kills + trace checking) and 4 (Tier-2 fault-injecting storage layer).
