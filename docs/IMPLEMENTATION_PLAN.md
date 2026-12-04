# Entropy Ledger: Implementation Plan

**Applies to:** SPECIFICATION.md v0.2-draft | **Status:** proposal, nothing started. Supporting document: on any conflict SPECIFICATION.md governs | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md (Phase 0 status, Phase 1 entry and items 1 to 3)

This plan covers how the phases in spec section 13 would be carried out. No phase after 0 has begun and no application code exists. Each phase has an entry condition; a phase does not start until the owner confirms its entry condition is met.

## Working rules for every phase

- **Tests first.** Each unit of code starts with failing tests. The first tests for any function or entry point try to break it: malformed input at each trust boundary (network bytes, CLI arguments, package files, database contents), collection sizes 0, 1 and many, boundaries (first and last slot, L = 0 and 1021, attempt R - 1 and R), and the failure path of each dependency.
- **Every rejection test states the writes it expects.** "Bad input leaves no trace" is true for some inputs and wrong for others, and a test suite that applied it everywhere would either fail a correct receiver or push it toward uncounted verification. The four classes:

| Input class | Expected durable effect |
|---|---|
| Structurally invalid (wrong length, magic, version, reserved bits, epoch, direction, slot range), and invalid outbound plaintext at the sender | None: no row written, no attempt counted, no slot consumed |
| Well-formed packet with a bad tag | Exactly one attempt consumed; slot stays OPEN, or becomes LOCKED on the last attempt |
| Good tag, frame fails parsing | Slot terminal (REJECTED_AUTHENTICATED_FORMAT); no inbox row |
| Verification interrupted after the attempt was reserved | The reserved attempt stays consumed |

- **Negative controls are part of the deliverable.** For each safety test there is a deliberately broken variant that the test must catch. A safety test with no failing variant is not counted as evidence.
- **Expected and actual values never come from the same function** (spec 5.4).
- **Test runs.** While working on a change, run the tests that cover it. Run the whole suite once per batch of work and once before a phase is declared complete.
- **Small commits**, each one a tested unit.
- **Secrets never enter the repository.** Before the first file that could hold vault bytes, a ledger or a plaintext trace exists, add ignore rules for them (Phase 2 entry task). Public tests use labeled synthetic fixtures only.
- **Long jobs.** Anything expected to run longer than 10 minutes (large TLC runs, experiment sweeps, vault provisioning) checkpoints per unit of work, writes each unit to a temporary name and renames on completion, and resumes on re-run. The first real run of any such job is previewed to the owner (parameters, machine, expected runtime, side effects, success signal) and waits for a go-ahead. Provisioning is the one exception to "resume": an interrupted provisioning run discards the epoch (AM-13).
- **Measured results and tunables** go into DECISION_LOG.md or a runbook in the same change that produces them.

## Phase 0: specification and review (in progress)

**Done:** THREAT_MODEL.md, SECURITY_ARGUMENT.md, REVIEW_FINDINGS.md, DECISION_LOG.md, this plan.

**Completed 2026-12-01:** owner rulings on D-03, D-05, D-07, D-13, D-14, D-15, D-16, D-18, D-20, D-21; SPECIFICATION.md v0.2-draft with the accepted amendments (commit 303cd09); document locations reconciled (D-18); outside review ruled on (D-20: two AI reviews do not satisfy the Phase 0 exit; TEST-only modeling may proceed under that exception).

**Remaining (as of 2026-12-04, after THIRD_REVIEW.md)**

1. Owner rules on D-22, D-23, D-24 and D-25, and confirms D-17.
2. Apply the accepted amendments AM-19 to AM-30 to produce SPECIFICATION.md v0.3-draft; record each ruling in DECISION_LOG.md.
3. Review by a human cryptographer of the construction, the bound and SECURITY_ARGUMENT Claims 5, 6 and 8. Required for the Phase 0 exit and before any RESEARCH claim; not required for TEST-only modeling (D-20).

**Exit:** the specification's Phase 0 condition (section 13). Not met.

## Phase 1: formal model and negative controls

**Entry:** either the Phase 0 exit, or the D-20 exception (TEST-only modeling, no secrets) together with the owner's explicit go-ahead. In both cases: D-14 decided (done), and the model's assumptions, transition semantics and failure oracles agreed. As of 2026-12-04 the last condition is not met; THIRD_REVIEW.md section 5 lists what closes it (rulings D-22, D-24, D-25 and a v0.3-draft specification). The final value of R is not needed: the model is parameterized and checked at R = 1..2.

**Work** (items 2a, 3 and 4 below still follow spec v0.2 section 9 and will change with amendments AM-22 to AM-24, AM-27 and AM-29 once those are in the specification)

1. `formal/Protocol.tla`: variables and actions per spec section 9, plus the additions in AM-12: uncertain commit outcome, epoch import and retirement, and the final-attempt rule expressed on durable state. The sender may be modeled as a monotonic cursor if convenient; spec v0.2 section 7.1 permits that representation and does not require it, and the model does not make it mandatory for the implementation.
2. Safety properties S1 to S9 as invariants. Add: at most one distinct wire value per slot is ever emitted by the legitimate sender, in original transmission or retry (follows from S1 and S2, checked directly; values injected or modified by the adversary stay in the network model and are not covered by this property); a terminal receive slot is never verified again.
2a. Ghost histories that no rollback action rewinds: every acceptance event and every MAC check, alongside the spec's existing history of seals. Properties over them: at most one lifetime acceptance per packet; at most R lifetime checks per slot; attempt counters never decrease. These are verification instruments only, not a proposed anti-rollback mechanism.
3. Conditional liveness under the premise stated in the specification. (This item used to say "with the retry rule chosen under AM-16"; AM-16 chose no retry rule. The premise in v0.2 does not account for attempts consumed by crashes and is to be replaced by AM-22.)
4. Negative-control models, each in its own configuration and each expected to fail a named property:

| Variant | Expected violation |
|---|---|
| Sender rollback | S1 |
| Receiver rollback | Lifetime acceptances per packet; lifetime checks per slot (the history properties in 2a). The current-state invariants S4 and S5 are expected to keep passing, which is the reason the histories exist |
| Allocation after send | S1 or S2 |
| Receiver deduplication removed | S4 |
| Verification before attempt reservation | S5 |
| Cloned sender ledger (two instances, each with its own copy) | S1 |
| Non-atomic allocation (read cursor and write cursor in separate steps) | S1 |
| Single-transaction sender (construct before any commit, then crash) | S1 |
| Lost committed burn (durability failure) | S1 |

Two live senders sharing one correctly serialized ledger are not a negative control: they allocate distinct slots and S1 holds. Process exclusivity is tested separately in Phase 3. If a predeclared control does not fail, the control is wrong and gets fixed; the model is not weakened to produce a counterexample.

Each saved counterexample for the rollback controls shows the first acceptance or check, the rollback, and the repeat.

5. Record for every run: TLC version, configuration, bounds, distinct states, depth, wall time.

**Where it runs:** small configurations on the desktop or laptop. Any configuration expected to exceed 10 minutes runs on the Claude VM with TLC checkpointing enabled, after a preview.

**Exit:** all invariants hold in the bounded configurations; every negative control fails with a counterexample that is saved and explained in one paragraph.

**Limits to state in the write-up:** finite bounds; the cryptography is an abstract "authentic" predicate; atomic commit is assumed, not shown.

## Phase 2: primitives, parser, provisioning (TEST profile)

**Entry:** Phase 1 exit. Ignore rules for vaults, ledgers and traces committed first.

**Order of work**

1. `framing.py`: fixed-length packet parse and build; plaintext frame validate and parse as one shared function (AM-09).
   - Tests cover: every length from 0 to 1073 and a much larger input; each header field wrong one at a time; reserved bytes nonzero; slot index at 0, N - 1, N, 2^64 - 1; L at 0, 1, 1021, 1022, 65535; nonzero padding; each class of invalid UTF-8; a multi-byte character ending exactly at the last payload byte.
2. `otp.py`: exact-length XOR; refuses unequal lengths.
3. `authentication.py`: reference Toeplitz MAC by direct bit-matrix multiplication.
   - Tests: the spec's n = 3 example; a mid-size hand-checked vector crossing byte boundaries (AM-15); exhaustive check for small n and t that T D is uniform for every nonzero D and that tag pairs are uniform for every distinct input pair (spec C02). This exhaustive check is the first mechanical confirmation of SECURITY_ARGUMENT Claims 2 and 3.
   - An optimized variant, if written, is tested bit-for-bit against the reference on random inputs.
4. Independent vectors: a second implementation of the MAC and framing written separately from the first (different approach, ideally a different language), used only to produce expected values (spec C01). Decide who or what writes it; an implementation by the same author from the same text is weaker evidence and should be labeled as such.
5. `provisioning.py`, `vault.py` for TEST only: package and manifest format, role and size checks, epoch_id rule (AM-07), in-package checksums (AM-13), import refusal on any mismatch or collision.
   - Both complete packages are verified against the same original manifest, over P, S and B and their layout. Activation order: package persisted and validated first, epoch activated in the ledger second; a partial import stays inactive; recovery re-validates the binding.
   - Tests: wrong role, wrong sizes, truncated package, extra bytes, duplicate epoch_id (including a retired one), zero slots, one slot, crash between package write and ledger activation.
   - Corruption tests, one field at a time: a flipped bit in S, in B, and in P. The P case is the one that matters most: without the integrity check the packet authenticates and decrypts to different plaintext, so the test must show that import refuses the package, and a companion test with the check bypassed must show the wrong plaintext being accepted (the negative control).
6. Log audit test: run every code path with a recognisable synthetic secret and assert its bytes appear in no log, exception message or audit row.

**Exit:** spec Phase 2 condition, plus the list of input classes covered and deliberately skipped, reported to the owner.

## Phase 3: ledger, client, relay

**Entry:** Phase 2 exit.

**Order of work**

1. `ledger.py`: schema, explicit transactions, startup configuration check (AM-03), exclusive process lock and installation binding (AM-04, AM-06).
   - Tests: a second connection cannot allocate while the first holds the write lock (F-21); a second process cannot start on the same ledger path; a ledger moved to a different installation is refused; wrong journal or synchronous setting is refused. A copy made elsewhere on the same installation is not caught by the installation identifier and each copy can take its own lock; a test documents that this case is not detected, unless the owner chooses to add a registry of authorized ledger locations.
2. Sender path (spec 7.1 with AM-06, AM-18). Tests R01 to R03, R06, R07, R09 with real subprocess kills at each boundary, and a property-based stateful test against a simple reference model of the sender.
3. Receiver path (spec 7.2 with AM-05, AM-16). Tests C03 to C05, N02 to N04, R04, R05, R10, and stateful tests for attempt accounting at 0, 1, R - 1 and R attempts.
4. Trace emission: each public state transition is logged in a form that can be checked against the TLA+ next-state relation (AM-12). A sample of test traces is checked on each full-suite run.
5. `relay.py` and the in-process transport. The relay handles only opaque 1072-byte blobs.
6. `protocol.py`, minimal `cli.py`. Two clients exchange text using a synthetic vault.

**Not in this phase:** any user interface beyond the CLI; any real entropy; any real message content.

**Exit:** spec Phase 3 condition; all Tier 1 crash cases pass on Windows and Linux; negative controls fail as expected.

## Phase 4: fault harness and experiments

**Entry:** Phase 3 exit; experiment scenarios, seeds and pass criteria written down and committed before any run (spec section 12).

**Work**

1. Simulator scenarios per spec section 12, with fixed seed sets and separate holdout seeds.
2. Tier 2 crash evidence (D-14), aimed at loss of the burn commit:
   - A deterministic fault-injecting storage layer under SQLite that discards or reorders writes never synced. With the required settings no committed burn is lost; with synchronous commits disabled the negative control must lose one.
   - Hard-stop of a whole VM from the hypervisor at each persistence boundary, as partial integration evidence for one named stack. A negative control that survives here is recorded as inconclusive.
   - For each test, record which volatile layers the fault destroys, the hypervisor and disk settings, and what the result does and does not show.
3. R comparison (D-05): the injection and exhaustion scenarios run at R = 8 and R = 256, recording receiver work, reservation latency, lockouts and useful delivery.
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
