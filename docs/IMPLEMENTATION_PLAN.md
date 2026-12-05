# Entropy Ledger: Implementation Plan

**Applies to:** SPECIFICATION.md v0.3-draft | **Status:** proposal, nothing started. Supporting document: on any conflict `SPECIFICATION.md` governs (D-25) | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md; 2026-12-05 after FOURTH_REVIEW.md (aligned with v0.3-draft: AM-19 to AM-43, RF-04, D-17, D-22 to D-28)

This plan covers how the phases in spec section 13 would be carried out. No phase after 0 has begun and no application code exists. Each phase has an entry condition; a phase does not start until the owner confirms its entry condition is met.

## Working rules for every phase

- **Tests first.** Each unit of code starts with failing tests. The first tests for any function or entry point try to break it: malformed input at each trust boundary (network bytes, CLI arguments, package files, database contents), collection sizes 0, 1 and many, boundaries (first and last slot, L = 0 and 1021, attempt R - 1 and R), and the failure path of each dependency.
- **Every rejection test states the writes it expects.** "Bad input leaves no trace" is true for some inputs and wrong for others, and a test suite that applied it everywhere would either fail a correct receiver or push it toward uncounted verification. The four classes:

| Input class | Expected durable effect |
|---|---|
| Structurally invalid (wrong length, magic, version, reserved bits, non-`ACTIVE` epoch, wrong direction, slot out of range), and invalid outbound plaintext at the sender | None: zero durable writes (no slot row, no `audit` row, no attempt counted, no slot consumed) |
| Well-formed packet with a bad tag on an eligible `OPEN` slot (`attempt_count < R`) | Exactly one attempt consumed; slot stays `OPEN`, or becomes `LOCKED` on attempt `R` |
| Well-formed packet (bad tag or replay) on a terminal slot (`ACCEPTED`, `REJECTED_AUTHENTICATED_FORMAT`, `LOCKED`) or unowned exhausted `OPEN` slot (`attempt_count == R`) | Zero MAC checks, zero attempt increments, zero `inbox` rows, zero `audit` writes (unowned `OPEN` at `R` may transition to `LOCKED`) |
| Good tag on an eligible `OPEN` slot (`attempt_count < R`), frame fails parsing | Slot terminal (`REJECTED_AUTHENTICATED_FORMAT`); zero `inbox` rows; critical security anomaly surfaced locally (D-28) |
| Verification interrupted after the attempt was reserved | The reserved attempt stays permanently consumed and cannot be reclaimed |

- **Negative controls are part of the deliverable.** For each safety test there is a deliberately broken variant that the test must catch. A safety test with no failing variant is not counted as evidence.
- **Expected and actual values never come from the same function** (spec 5.4).
- **Test runs.** While working on a change, run the tests that cover it. Run the whole suite once per batch of work and once before a phase is declared complete.
- **Small commits**, each one a tested unit.
- **Secrets never enter the repository.** Before the first file that could hold vault bytes, a ledger or a plaintext trace exists, add ignore rules for them (Phase 2 entry task). Public tests use labeled synthetic fixtures only.
- **Long jobs.** Anything expected to run longer than 10 minutes (large TLC runs, experiment sweeps, vault provisioning) checkpoints per unit of work, writes each unit to a temporary name and renames on completion, and resumes on re-run. The first real run of any such job is previewed to the owner (parameters, machine, expected runtime, side effects, success signal) and waits for a go-ahead. Provisioning is the one exception to "resume": an interrupted provisioning run discards the epoch (AM-13).
- **Measured results and tunables** go into DECISION_LOG.md or a runbook in the same change that produces them.

## Phase 0: specification and review (Gate B met; Gate A pending human review)

**Completed 2026-12-01:** THREAT_MODEL.md, SECURITY_ARGUMENT.md, REVIEW_FINDINGS.md, DECISION_LOG.md, this plan; owner rulings on D-03, D-05, D-07, D-13 to D-16, D-18, D-20, D-21; `SPECIFICATION.md` v0.2-draft (commit `303cd09`).

**Completed 2026-12-04 / 2026-12-05:** third and fourth independent AI reviews (`THIRD_REVIEW.md`, `FOURTH_REVIEW.md`, plus `SECOND_REVIEW_FOLLOWUP.md`); owner rulings recorded on D-17 and D-22 to D-28; amendments AM-19 to AM-43 (including RF-04) applied in `SPECIFICATION.md` v0.3-draft; all supporting documents aligned.

**Remaining for Gate A (Phase 0 exit / RESEARCH claims):**
1. Review by a human cryptographer of the construction, the authentication bound, and `SECURITY_ARGUMENT.md` Claims 5, 6, and 8. Required before any RESEARCH claim or adoption of Claim 8 (D-20, D-21); not required for TEST-only Phase 1 modeling under D-20.

**Exit status:** Gate A (human cryptographic review) not met. Gate B (Phase 1 entry under the D-20 TEST-only exception) is **met** in `SPECIFICATION.md` v0.3-draft, pending only the owner's explicit go-ahead to begin Phase 1.

## Phase 1: formal model and negative controls

**Entry:** either Gate A (Phase 0 exit), or Gate B (the D-20 TEST-only modeling exception, now satisfied by `SPECIFICATION.md` v0.3-draft) together with the owner's explicit go-ahead. The final value of `R` is not needed: the model is parameterized and checked at `R = 1..2`.

**Work** (checked against `SPECIFICATION.md` v0.3-draft section 9)

1. `formal/Protocol.tla`: variables and actions per spec v0.3 section 9, including uncertain commit outcomes, import lifecycle (`ABSENT`, `STAGED`, `ACTIVE`, `RETIRED`, with `STAGED` cleanup/replacement), serialized local epoch retirement interleaved with send/receive/outbox dispatch, one-shot construction authority + durable `op_id` (D-22), one-shot receive-check authority (`S5c`), and the recovery-only lock rule. Representing `FREE`/`BURNED` as a monotonic cursor per `(epoch_id, direction)` is optional. Model `inbox` as a sequence or bag so duplicate insertions are expressible.
2. Properties classified into **state invariants** (`S4`, `S5a`, `S6`), **step properties** (`S2`, `S3`, `S5b`, `S5c`, `S7`, `S8`, `S9`), and **unrewound ghost-history properties** (`S1` over constructions and seals, `H1` lifetime acceptances, `H2` lifetime MAC checks `<= R`, `H3` no MAC check after terminal). Also check directly that legitimate sender transmissions emit at most one distinct wire value per slot.
3. Uninterrupted-processing safety property and crash-bounded conditional liveness anchored at the receiver's reservation step (`state == OPEN /\ attempt_count < R /\ epoch == ACTIVE`), per spec v0.3 section 9.
4. Negative-control models, each in its own TLC configuration matching the exact table in `SPECIFICATION.md` v0.3 section 9 (every `Must fail` property fails with a saved, explained counterexample; every `Must keep passing` property passes in the same mutated model; `Receiver rollback` and `Lost committed reservation` are run without `S5b` so TLC reaches `H1`/`H2`; oracle checks and redundancy checks are labeled separately from design controls).
5. Record for every run: TLC version, configuration, bounds, distinct states, depth, wall time.

**Where it runs:** small configurations on the desktop or laptop. Any configuration expected to exceed 10 minutes runs on the Claude VM with TLC checkpointing enabled, after a preview.

**Exit:** all invariants hold in the bounded configurations; every negative control fails with a counterexample that is saved and explained in one paragraph.

**Limits to state in the write-up:** finite bounds; the cryptography is an abstract "authentic" predicate; atomic commit is assumed, not shown.

## Phase 2: primitives, parser, provisioning (TEST profile)

**Entry:** Phase 1 exit. Ignore rules for vaults, ledgers and traces committed first.

**Order of work**

1. `framing.py`: fixed-length packet parse and build; plaintext frame validate and parse as one shared function (AM-09).
   - Tests cover: every length from 0 to 1073 and a much larger input; each header field wrong one at a time; reserved bytes nonzero; slot index at 0, N - 1, N, 2^64 - 1; L at 0, 1, 1021, 1022, 65535; nonzero padding; each class of invalid UTF-8; UTF-8 BOM (`U+FEFF`) preservation; a multi-byte character ending exactly at the last payload byte.
2. `otp.py`: exact-length XOR; refuses unequal lengths.
3. `authentication.py`: reference Toeplitz MAC by direct bit-matrix multiplication, plus the optimized pure-Python `int.bit_count()` implementation (AM-43).
   - Tests: the spec's n = 3 example; a mid-size hand-checked vector crossing byte boundaries (AM-15); exhaustive check for small n and t that T D is uniform for every nonzero D and that tag pairs are uniform for every distinct input pair (spec C02); toy-size exact game-tree verification of Claims 5 and 8 if feasible (`THIRD_REVIEW.md` section 6).
   - The `int.bit_count()` implementation MUST match the direct bit-matrix reference bit-for-bit on all vectors and random inputs (C01).
4. Independent vectors: a second implementation of the MAC and framing written separately from the first (different approach, ideally a different language), used only to produce expected values (spec C01). Decide who or what writes it; an implementation by the same author from the same text is weaker evidence and should be labeled as such.
5. `provisioning.py`, `vault.py` for TEST only: package and manifest format, immutable local endpoint role check (D-26), `1 <= N <= 2^63 - 1` bounds (AM-37), `epoch_id` rule (D-17), in-package checksums (AM-13), non-secret `package_binding_id` (AM-38), atomic temp-file + `fsync(file)` + `rename` + `fsync(dir)` staging (AM-38), and import refusal on any mismatch or collision with `ACTIVE`/`RETIRED` epochs.
   - Both complete packages are verified against the same original manifest, over P, S and B and their layout. Activation order: package persisted (`fsync` + `rename` + dir `fsync`) and validated first, epoch activated in the ledger second; a partial import stays `STAGED` (inactive, eligible for explicit cleanup/replacement); recovery re-validates the binding.
   - Tests (P01, P02): role mismatch against local role, wrong sizes, truncated package, extra bytes, duplicate `ACTIVE` or `RETIRED` `epoch_id`, `N = 0` rejected, `N = 1` accepted, crash between package write and ledger activation (`STAGED` recovery and replacement).
   - Corruption tests (P01), one field at a time: a flipped bit in S, in B, and in P. For P, use a frame-preserving pad mutation (such as `A` to `@`) in the bypassed-integrity negative control so the test proves altered plaintext is accepted when the check is bypassed while normal import refuses the package.
6. Log audit test: run every code path with a recognisable synthetic secret and assert neither secret bytes nor secret-derived binding digests appear in any log, exception message, `audit` row, or public evidence output.

**Exit:** spec Phase 2 condition, plus the list of input classes covered and deliberately skipped, reported to the owner.

## Phase 3: ledger, client, relay

**Entry:** Phase 2 exit.

**Order of work**

1. `ledger.py`: schema (`endpoint_meta`, `epochs`, `tx_slots`, `outbox`, `rx_slots`, `inbox`, `audit`), explicit transactions with no implicit driver transactions, single write-capable connection factory setting and reading back `journal_mode`, `synchronous`, AND `PRAGMA foreign_keys = ON` (D-23, AM-39), commit-error cleanup/reset, startup `PRAGMA integrity_check` + cross-table invariant checks (R10), OS-level exclusive process lock independent of SQLite connections (R14), and `fsync`'d `install_id` binding.
   - Tests (R10, R14, R15, R21, R23): API refuses a second write-capable connection; factory refuses wrong `journal_mode`, `synchronous`, or `foreign_keys`; low-level raw-connection test (R15) verifies `BEGIN IMMEDIATE` blocks a second raw writer; second OS process cannot start on the same ledger path while OS lock stays held across SQLite connection reset; moved ledger is refused; corrupted ledger fails startup checks; zero durable `audit` writes on pre-check discards (R23). A same-installation directory copy is documented as undetected by `install_id`.
2. Sender path (spec 7.1 with D-22, D-24, D-27, AM-37): one-shot construction authority, durable `op_id`, per-`(epoch_id, direction)` allocation, designated `default_send_epoch_id`, definitely-failed seal abandonment, and serialized retirement. Tests R01 to R03, R06 (in-process concurrent callers), R07, R09, R20, R22 with real subprocess kills at each boundary, plus a Hypothesis stateful test against a reference sender model.
3. Receiver path (spec 7.2 with D-05, D-24, D-27, D-28, AM-40, AM-42): non-`ACTIVE` epoch rejection, one-shot receive-check authority, critical surfacing of `REJECTED_AUTHENTICATED_FORMAT`, per-`(epoch_id, direction)` inbox order, and serialized retirement. Tests C03 to C05, N02 to N04, R04 (including `R` consecutive kills locking the slot), R05, R10, R22, R23, X01, and stateful attempt-accounting tests at 0, 1, R - 1 and R attempts.
4. Trace emission: each public state transition is logged in a form that can be checked against the TLA+ next-state relation (AM-12). A sample of test traces is checked on each full-suite run.
5. `relay.py` and the in-process transport: opaque 1,072-byte blobs with strictly unconditional dequeue/ack behavior independent of validation or MAC outcomes (AM-35, N05).
6. `protocol.py`, minimal `cli.py` (`--role` on `el init`, `el epoch import|use|retire`, `el send [--epoch]`, `el receive`, `el retry`, `el status`). Keep `protocol.py` strictly UI-agnostic around a single owning `Endpoint` facade returning typed JSON-serializable result objects, exposing read-only query methods (`get_status`, `list_epochs`, `get_inbox`, `get_outbox`, `get_alerts`), emitting structured public events (shared with TLA+ trace checking), and keeping relay I/O outside DB transactions and retirement locks so any Phase 5 UI (TUI or local `127.0.0.1` web view) can wrap `Endpoint` with zero core changes (see `docs/ROADMAP.md`). Two clients exchange text using a synthetic vault.

**Not in this phase:** any user interface beyond the CLI; any real entropy; any real message content.

**Exit:** spec Phase 3 condition; all Tier 1 crash cases pass on Windows and Linux; negative controls fail as expected.

## Phase 4: fault harness and experiments

**Entry:** Phase 3 exit; experiment scenarios, seeds and pass criteria written down and committed before any run (spec section 12).

**Work**

1. Simulator scenarios per spec section 12, with fixed seed sets and separate holdout seeds.
2. Tier 2 crash evidence (D-14, AM-21, AM-38), covering all five persistence boundaries:
   - A deterministic fault-injecting storage layer under SQLite and the vault file layer that discards or reorders unsynced writes. Required settings must preserve: (a) sender burn (R11), (b) receiver attempt reservation (R16), (c) receiver inbox-and-terminal commit (R17), (d) epoch retirement and tombstone (R18), and (e) vault package `fsync(file)` + `rename` + `fsync(dir)` prior to SQLite `ACTIVE` activation (P03). Negative controls with synchronous commits / `fsync` disabled (R12, R19, R21 unsafe secondary write, P03 no-fsync) must lose the targeted commit/file and demonstrate the consequence against an external record.
   - Hard-stop of a whole VM from the hypervisor at each persistence boundary, as partial integration evidence for one named stack. A negative control that survives here is recorded as inconclusive.
   - For each test, record which volatile layers the fault destroys, the hypervisor and disk settings, and what the result does and does not show.
3. R comparison (D-05, AM-43): run the injection and exhaustion scenarios at R = 8 and R = 256 using the bit-identical `int.bit_count()` Toeplitz implementation, recording receiver work, reservation latency, lockouts and useful delivery.
4. Metrics per spec section 12, including entropy consumed per accepted payload byte under each loss and injection scenario, and slots wasted by the burn-then-seal gap (D-12).
5. Evidence package: results, public fixture hashes, versions. No secret-derived values.

**Where it runs:** the Claude VM for sweeps; VM hard-stop tests need a disposable VM on the Proxmox host and must be previewed, since they involve stopping a VM abruptly.

**Exit:** spec Phase 4 condition. Failures are recorded, not only successes.

## Phase 5: demonstration and physical entropy feasibility

**Entry:** Phase 4 exit; D-15 design decided.

**Work**

1. Provisioning procedure document: source, min-entropy model and its justification, extractor and seed, resulting delta, machine and media handling, residue, copy verification (AM-01, AM-13).
2. Feasibility measurements: raw generation rate, extraction ratio, time and storage to provision a vault of a stated size.
3. Demonstration that makes the TEST and RESEARCH profiles impossible to confuse.

**Exit:** spec Phase 5 condition. No RESEARCH claim is made unless item 1 has been reviewed.

## Phase 6 (optional): hardware anti-rollback and erasure

Separate threat model and evidence. Candidate items carried from this review: a hardware monotonic counter protecting the sender cursor; best-effort overwrite of used slots (F-15); the recycled-seed variant (F-12, D-03) if a reviewed proof exists by then.

## Mapping from findings to phases

| Finding | Closed by |
|---|---|
| F-01 | Spec v0.2 text (Phase 0); procedure (Phase 5) |
| F-02 | Spec v0.2 text (Phase 0); comparison and no-response tests (Phase 3) |
| F-03 | Spec v0.2 text (Phase 0); startup check (Phase 3); VM tests and negative control (Phase 4) |
| F-04 | Spec v0.2 text (Phase 0); negative controls (Phase 1); tripwires (Phase 3) |
| F-05 | Decision D-05 (Phase 0); lock surfacing (Phase 3) |
| F-06 | Spec v0.2 text (Phase 0); lock and owner token tests (Phase 3) |
| F-07, F-13 | Spec v0.2 text (Phase 0); provisioning tests (Phase 2) |
| F-08 | Held until the Claim 8 proof is reviewed (D-21) |
| F-11, F-14, F-18, F-19 | Spec v0.2 text (Phase 0) |
| F-09 | Spec v0.2 text (Phase 0); shared validator and vectors (Phase 2) |
| F-10 | Model additions (Phase 1); trace checking (Phase 3) |
| F-12, F-15 | Open research (Phase 6) |
| F-16, F-17 | Spec v0.2 text (Phase 0); CLI and relay (Phase 3) |
| F-20 | Spec v0.2 text (Phase 0); model (Phase 1) |
| F-21 | Ledger tests (Phase 3) |
