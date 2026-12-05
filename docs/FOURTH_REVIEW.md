# Entropy Ledger: Fourth Independent Adversarial Review

**Date:** 2026-12-05 | **Reviewed commit:** `87a83f6` (`SPECIFICATION.md` v0.2-draft, supporting documents revised 2026-12-04, `THIRD_REVIEW.md`, and untracked `SECOND_REVIEW_FOLLOWUP.md`) | **Status:** Phase 0 review record (historical once applied in `SPECIFICATION.md` v0.3-draft).

## 1. Scope and Reviewer Limits

This review audited the complete Phase 0 corpus—including the unreviewed 2026-12-04 rewrites of `SECURITY_ARGUMENT.md` Claims 5, 6, 7, and 8, the proposed `THIRD_REVIEW.md` amendments AM-19 to AM-30, the core protocol state machine, SQLite/OS persistence boundaries, and the Phase 1 TLA+ oracle specifications.

**Limits:** This is an independent AI adversarial review performed by hand with no code execution, model checking, or external literature re-audit. Under `DECISION_LOG.md` D-20, it does not substitute for review by a human cryptographer before RESEARCH claims or adoption of Claim 8 (AM-08 / D-21).

## 2. Verdict on the Unreviewed 2026-12-04 Proof Rewrites

- **Core cryptographic construction:** No break found in the OTP + per-slot masked binary Toeplitz MAC construction or capacity/bound arithmetic.
- **Claim 5 (one-slot adaptive bound) and Claim 6 (cumulative domain bound):** The counterfactual-experiment repair preserving genuine packet processing is mathematically sound, modulo two formal tightenings (FR-01, FR-02).
- **Claim 7 (non-ideal entropy composition):** Sound in structure, with one formal strengthening required on joint seed independence (FR-02).
- **Claim 8 (active secrecy via stopped coupling):** The lazy-pad coupling stopped at `F` (`BAD_MAC_ACCEPT`) closes the TR-01 / RF-02 gaps and yields valid marginals for each world alone. Keep D-21 held until human cryptographic review, and tighten the storage-exhaustion A6 caveat and Step 4 phrasing (FR-02).

## 3. Findings (FR-01 to FR-14)

| ID | Sev | Area | Summary | Amendment |
|---|---|---|---|---|
| FR-01 | Major | Crypto / Model | Uncommitted-but-emitted packet triggers `F` with probability 1 under Section 1.1's definition of genuine packet; S2 and A5 are missing from `SECURITY_ARGUMENT.md` assumptions/Uses lines, and TLA+ ideal-MAC diverges from real crypto without S2 | AM-31 |
| FR-02 | Medium | Crypto proofs | Four proof tightenings: Claim 5 early-gift necessity; Claim 6 early-gift + $W_{-j}$ measurability of before/after seal; Claim 7 joint seed independence of $(X_1,\dots,X_m,E)$; Claim 8 variable-length `inbox.plaintext` storage-exhaustion channel against A6 + Step 4 wording | AM-32 |
| FR-03 | High | Provisioning | "Reject role mismatch" has no local reference role; delivering the same role package to both endpoints causes silent, immediate pad reuse on every slot | AM-33 (D-26) |
| FR-04 | High | Multi-epoch | Simultaneous `ACTIVE` epochs are normal during replenishment, yet spec has per-direction cursors (must be per `(epoch_id, direction)`), unspecified send-epoch selection, undefined cross-epoch inbox order, and step-1 check saying "unknown epoch" rather than "non-ACTIVE epoch" | AM-34 (D-27) |
| FR-05 | High | Relay / Timing | Unspecified relay dequeue/ack timing can create a direct verification oracle if the receiver only dequeues/acks packets after MAC verification or acceptance | AM-35 |
| FR-06 | Medium | Receiver UX/Sec | `REJECTED_AUTHENTICATED_FORMAT` implies forgery (`F`), post-import pad corruption, or peer fault/compromise, yet Section 7.2 only requires surfacing `LOCKED` and failed attempts | AM-36 (D-28) |
| FR-07 | Medium | Retirement | D-24(a) serialization must wait only on in-memory live operations (waiting on durable `BURNED`/`OPEN` rows deadlocks on abandoned slots), and must cover outbox dispatch initiation to prevent post-retirement transmission races | AM-36 (D-24) |
| FR-08 | Medium | Lifecycle | Three gaps: definitely-failed seals must abandon without retry (and uncertain burns must never mint construction capability from durable state); crashed `STAGED` packages need an explicit cleanup/replace path; `N` lacks explicit bounds (`1 <= N <= 2^63 - 1`) | AM-37 |
| FR-09 | High | Tier-2 / Custody | Vault package creation lacks `fsync(file)` + atomic `rename` + `fsync(dir)` before SQLite `ACTIVE` commit (Tier-2 power-loss gap); ledger-to-package binding must not leak secret-derived digests into public logs or evidence | AM-38 |
| FR-10 | High | SQLite / OS | Contradiction between R06 (concurrent senders), R14 (single process), R15 (second write connection), and D-23(a); OS process lock must be independent of SQLite connections; factory must enforce and read back `PRAGMA foreign_keys = ON`; commit error cleanup and startup integrity/invariant checks (R10) | AM-39 |
| FR-11 | Medium | Availability | Writing `audit` rows on pre-check discards (structural error, non-`ACTIVE` epoch, wrong direction, out-of-range slot, terminal/exhausted slot) allows unbounded disk exhaustion via `SQLITE_FULL` | AM-40 |
| FR-12 | Medium | TLA+ / Oracles | Four formal oracle bugs: `S5c` allows reclaiming a crashed reservation; sender rollback violates S2 unless S2 is explicitly a step property; lost committed reservation forgot `without S5b`; liveness premise must anchor at the receiver's reservation step | AM-41 |
| FR-13 | Medium | Dropped RF-04 | `SECOND_REVIEW_FOLLOWUP.md` RF-04 (slot-state eligibility preconditions on row X01 and rejection table) was dropped from `THIRD_REVIEW.md`'s amendment table | AM-42 |
| FR-14 | Minor | Performance | Naive $128 \times 8448$ nested Python loops (~50–120 ms/MAC) will bottleneck Phase 4 sweeps and distort D-05 `R=8` vs `R=256` durability benchmarks; document pure-Python `int.bit_count()` optimization verified bit-for-bit against reference | AM-43 |

## 4. Amendment Table (AM-31 to AM-43)

Numbering continues from AM-30 in `THIRD_REVIEW.md`. All amendments below (together with AM-19 to AM-30 from `THIRD_REVIEW.md`) are applied in `SPECIFICATION.md` v0.3-draft and aligned across `SECURITY_ARGUMENT.md`, `THREAT_MODEL.md`, `DECISION_LOG.md`, and `IMPLEMENTATION_PLAN.md` following owner instruction ("make it airtight. fix all gaps.", 2026-12-05). AM-08 remains held under D-21.

| ID | From | Documents changed | Summary of change |
|---|---|---|---|
| AM-31 | FR-01 | `SECURITY_ARGUMENT.md` (2, Claims 1/4/5/6), `SPECIFICATION.md` (9) | Add A5 to Claims 1, 4, 5, 6; state S2 (no wire emission before outbox commit) explicitly in A2/A3; note TLA+ ideal-MAC reliance on S2 |
| AM-32 | FR-02 | `SECURITY_ARGUMENT.md` (Claims 5, 6, 7, 8), `THREAT_MODEL.md` (3.3, 8) | Tighten Claim 5/6 early-gift & $W_{-j}$ measurability; require joint seed independence of $(X_1,\dots,X_m,E)$ in Claim 7; note variable-length `inbox` storage-exhaustion interaction with A6 and clean up Claim 8 Step 4 |
| AM-33 | FR-03 | `SPECIFICATION.md` (4, 6, 7, 10, 11), `DECISION_LOG.md` (D-26), `THREAT_MODEL.md` (5), `IMPLEMENTATION_PLAN.md` (Phase 2, 3) | Bind immutable local endpoint role (`A` or `B`) at endpoint creation; check `package.role == endpoint.local_role` on every import; require matched `(epoch_id, N, profile)` with complementary roles across provisioned pairs; update P02 |
| AM-34 | FR-04 | `SPECIFICATION.md` (6, 7, 7.1, 7.2, 10, 11), `DECISION_LOG.md` (D-27) | Per-`(epoch_id, direction)` allocation cursors; explicit designated active send epoch (no silent cross-epoch rollover); per-`(epoch_id, direction)` inbox order with no cross-epoch total order; reject non-`ACTIVE` epochs (`ABSENT`, `STAGED`, `RETIRED`) at step 1 |
| AM-35 | FR-05 | `SPECIFICATION.md` (2, 8, 11), `THREAT_MODEL.md` (5), `IMPLEMENTATION_PLAN.md` (Phase 3) | Relay fetch/dequeue/ack behavior MUST NOT depend in existence, content, or timing on validation or MAC verification outcomes; add check to verification matrix (N05) |
| AM-36 | FR-06, FR-07 | `SPECIFICATION.md` (6, 7.1, 7.2, 9, 11), `DECISION_LOG.md` (D-24, D-28) | Surface `REJECTED_AUTHENTICATED_FORMAT` immediately as a critical security anomaly; clarify D-24(a) retirement waits only on in-memory live operations (never durable `BURNED`/`OPEN` rows) and blocks new outbox transmission dispatch initiation |
| AM-37 | FR-08 | `SPECIFICATION.md` (4, 6, 7.1, 9, 11) | Definitely-failed seals abandon the slot without retry; uncertain burns never mint construction authority from durable state; allow explicit cleanup/replacement of never-activated `STAGED` packages; constrain `1 <= N <= 2^63 - 1` |
| AM-38 | FR-09 | `SPECIFICATION.md` (6, 7.3, 11), `THREAT_MODEL.md` (6), `IMPLEMENTATION_PLAN.md` (Phase 2, 4) | Atomic temp-file write + `fsync(file)` + `rename` + `fsync(dir)` before SQLite `ACTIVE` commit; add Tier-2 test row P03; forbid secret-derived binding digests in logs/evidence (use non-secret `package_binding_id` or classify binding digest as secret custody material) |
| AM-39 | FR-10 | `SPECIFICATION.md` (7, 7.1, 10, 11), `DECISION_LOG.md` (D-08, D-23), `IMPLEMENTATION_PLAN.md` (Phase 3) | Clarify R06 (in-process concurrency), R14 (OS process lock independent of SQLite connection), and R15 (low-level raw-connection transaction test); factory sets and reads back `PRAGMA foreign_keys = ON` alongside `journal_mode` and `synchronous`; mandatory transaction cleanup/reset on commit error; startup `PRAGMA integrity_check` + cross-table invariant checks for R10 |
| AM-40 | FR-11 | `SPECIFICATION.md` (7, 7.2, 11) | Forbid durable `audit` writes on pre-check discards (structural, non-`ACTIVE` epoch, wrong direction, out-of-range slot, terminal/exhausted slot); durable writes per epoch bounded by $O(N \cdot R)$; add row R23 |
| AM-41 | FR-12 | `SPECIFICATION.md` (9), `IMPLEMENTATION_PLAN.md` (Phase 1) | Explicitly classify all S1–S9 as state/step/history (S2 is a step property); define `S5c` via per-operation one-shot receive-check authority; run lost-committed-reservation negative control without `S5b`; anchor liveness at the receiver's reservation step |
| AM-42 | FR-13 (RF-04) | `SPECIFICATION.md` (11 row X01), `IMPLEMENTATION_PLAN.md` (Working rules) | Restrict bad-tag and authenticated-format write expectations to eligible slots (`OPEN` with `attempt_count < R`) and add explicit terminal/exhausted-slot rejection classes |
| AM-43 | FR-14 | `SPECIFICATION.md` (5.2, 12), `DECISION_LOG.md` (D-05), `IMPLEMENTATION_PLAN.md` (Phase 2, 4) | Keep nested-loop Toeplitz as reference oracle and specify pure-Python `int.bit_count()` implementation verified bit-for-bit against it for Phase 4 sweeps and D-05 benchmarks |
