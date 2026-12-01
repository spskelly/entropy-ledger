# Entropy Ledger: independent second review

Date: 2026-12-01. Reviewed baseline: `10bb2350812f75358ab8a7c186350d195c8b28a8`, branch `phase-0-review`, and specification v0.1 at `de5a170`.

## Assessment

Keep Phase 0 open. The original design is a credible research proposal, and Fable identified useful entropy, timing, durability and rollback issues. However, its amendments should not be accepted as a batch: some introduce contradictory requirements, some proposed negative controls would not detect their named failure, and its new active-confidentiality statement needs a fuller proof.

This is a review of six documents, not an implementation audit. Git confirms that Fable added five documents, did not change the specification, and added no application code. The checkout was clean when this review began. No evidence in this checkout establishes remote push status. This review changes neither the specification nor any owner decision and authorizes no subsequent phase.

I reviewed all six documents, with separate read-only cryptographic and state-machine reviews. I independently checked the algebra and arithmetic and executed tiny exhaustive checks. This remains an AI review, not independent human cryptographic assurance. There is no TLC model, application, durability experiment or physical-entropy evidence to validate yet.

## Findings requiring correction

Severity indicates the consequence if the text is implemented or claimed literally. High items must be resolved before their dependent implementation or security claim; Medium items should be corrected before model/test acceptance criteria are frozen.

### SR-01: High - the test plan contradicts durable attempt accounting

Evidence: `IMPLEMENTATION_PLAN.md:9`; `SPECIFICATION.md:124-128`.

The plan requires every bad input to leave no row written and no slot consumed. That is correct for public structural rejection and invalid outbound plaintext. It is false for a well-formed packet with an invalid tag: the receiver MUST durably consume an attempt before checking it. A valid tag followed by invalid plaintext format must permanently consume the slot.

Following the plan literally would either reject a correct receiver or encourage unlimited uncounted verification, invalidating the advertised bound.

Correction: divide input tests into public structural rejection (no attempt), MAC failure (durable attempt), authenticated format failure (durable terminal state), and interrupted verification (reserved attempt remains consumed). Specify expected writes for each. This is a new contradiction in Fable's plan, not a defect in the original receiver sequence.

### SR-02: High - pad-copy corruption can silently change accepted plaintext

Evidence: `REVIEW_FINDINGS.md:204-208`; `SPECIFICATION.md:98-106` and `SPECIFICATION.md:127`.

F-13 says a single flipped bit in a copied vault makes authentication fail. That is not true for the OTP field P. The MAC covers the received header and ciphertext using S and B, not the receiver's P. If only P differs, authentication still succeeds and the receiver decrypts a different frame.

Concrete counterexample: a one-byte text payload `A` has byte 0x41 at frame offset 3. Flip bit 0 of the receiver's pad byte at offset 3. The same authenticated ciphertext now decrypts to `@` (0x40), with unchanged type, length and canonical padding. Both are valid UTF-8. This is outside the matched-vault mathematical assumption, but it defeats the review's operational assumption that copying mistakes necessarily fail closed.

Correction: require private copy-integrity verification against the same original manifest for BOTH complete packages, covering P, S, B and their layout. State that checksums detect accidental corruption, not malicious replacement or information-theoretic authentication. Keep them secret. Decide whether subsequent vault corruption is excluded or detected on reads. Add a pad-only corruption test; a tag-key corruption test alone misses this case.

Also define cross-file activation: persist and validate the immutable package before activating its epoch in the ledger; partial imports remain inactive; recovery validates the binding between ledger and package. SQLite transactions alone cannot atomically install a separate vault file. This strengthens F-13 rather than identifying a network forgery attack.

### SR-03: Medium - receiver rollback tests need history outside the rolled-back state

Evidence: `IMPLEMENTATION_PLAN.md:45`; `REVIEW_FINDINGS.md:174`; `SPECIFICATION.md:142-149`.

The proposed negative control expects receiver rollback to violate current inbox uniqueness S4. Consider: accept packet k, restore the preceding snapshot, accept k again. Each current inbox has at most one row for k, so the existing invariant can pass while lifetime delivery repeats.

Correction: add non-rollback ghost histories for acceptance events and actual MAC checks. Check lifetime acceptance count and lifetime checks per slot, not just the current inbox and counter. Express counter monotonicity explicitly as a temporal/history property. Save counterexamples showing the first acceptance/check, rollback, and repeated acceptance/check. History is verification instrumentation, not a proposed anti-rollback implementation.

### SR-04: Medium - two other sender claims use the wrong safety property

Evidence: `DECISION_LOG.md:87`; `REVIEW_FINDINGS.md:262`; `IMPLEMENTATION_PLAN.md:49`; `SPECIFICATION.md:145`.

First, a single transaction covering allocation, construction and outbox insertion is not equally safe under S1. Construct a packet, crash before commit, then allocate the rolled-back slot and construct again. No packet need have reached the network, but S1 explicitly counts original seals never transmitted. Such a design can preserve the weaker property of no two exposed ciphertexts if transmission ordering is perfect. It does not preserve the specified no-repeated-construction property. Keep burn-first and correct the comparison.

Second, two live senders sharing one correctly serialized SQLite ledger do not automatically violate S1. BEGIN IMMEDIATE can still allocate distinct slots. A cloned ledger is different. Use cloning or deliberately non-atomic allocation as the negative control; test process exclusivity separately. Do not weaken the model just to make a predeclared counterexample appear.

### SR-05: Medium - the proposed power-loss evidence is too categorical

Evidence: `REVIEW_FINDINGS.md:88-94`; `THREAT_MODEL.md:110`; `IMPLEMENTATION_PLAN.md:104`.

The underlying concern is correct: process kills do not test loss of OS-buffered writes. SQLite's current documentation supports WAL/FULL or rollback/EXTRA for the stated durability objective. Fixing the settings is necessary, but does not prove the complete storage stack. [SQLite synchronous documentation](https://www.sqlite.org/pragma.html#pragma_synchronous).

Two corrections are needed:

1. Losing only the SEALED/outbox commit does not make a slot FREE if the earlier BURNED commit survives. Pad reuse requires loss of the burn or equivalent older-state recovery. Point tests at that actual causal failure.
2. A guest hard-stop does not necessarily discard writes already in the host page cache. Disabling SQLite sync does not guarantee any particular test loses a commit. QEMU documents that writeback can acknowledge data in the host page cache; the inference here is that killing the guest alone does not emulate loss of all host-volatile state. [QEMU cache documentation](https://www.qemu.org/docs/master/system/qemu-manpage.html).

Correction: retain named-stack VM tests as partial integration evidence, and add a controlled persistence model or fault-injecting VFS that can deliberately discard/reorder unsynced writes. SQLite describes this testing approach itself. A negative control that happens to survive is inconclusive, not proof that unsafe sync settings are safe. Record exactly which volatile layers the fault destroys. [SQLite crash testing](https://www.sqlite.org/atomiccommit.html#testing_atomic_commit_behavior).

### SR-06: Medium - Claim 8's stronger confidentiality theorem is not established by its written proof

Evidence: `SECURITY_ARGUMENT.md:119-127`; `REVIEW_FINDINGS.md:150-152`; `THREAT_MODEL.md:77`.

Claim 8 introduces pairwise statistical distance at most `Q / 2^128 + 2 delta`, stronger wording than the specification's deliberately limited passive-secrecy statement. Showing that each of two real message worlds is within epsilon of a common reject-forgeries world ordinarily gives `2 epsilon`, by the triangle inequality. The paragraph does not explain why only one epsilon is sufficient.

This is a proof gap, not a demonstrated false bound. A stronger coupling appears possible here: couple both message worlds to the same ciphertexts, hash seeds, masks and pre-forgery transcript, with different pads producing those same ciphertexts. Then the first MAC-valid forgery event can be shared. Write and review that argument, including adaptively selected plaintexts, legitimate replay, slot state and observable feedback, before promoting the numeric claim.

Define the bad event as the first MAC-valid non-genuine packet, including one rejected by the plaintext parser. Defining it only as inbox acceptance misses authenticated format failures. Specify the secrecy game and permitted application leakage: A6 currently excludes all plaintext-dependent visible endpoint behavior, whereas the explanation discusses arbitrary later application behavior. The theorem must distinguish its pre-bad-event assumption from what is permitted afterward.

Until resolved, retain the original narrower passive secrecy claim plus the authentication bound. Do not automatically adopt AM-08. In Claim 6, clarify that independence is unnecessary for the final union inequality, but the present derivation of each slot's bound still relies on independence from other slots' transcripts. Keep Q defined as a predetermined maximum attempt budget, as in the specification, rather than silently substituting the realized count from an adaptively stopped run.

### SR-07: Medium - the conditioning prohibition also bans the proposed valid solution

Evidence: `REVIEW_FINDINGS.md:62`, `REVIEW_FINDINGS.md:72`, `REVIEW_FINDINGS.md:283`; `SECURITY_ARGUMENT.md:117`.

The recommendation to forbid all hash-based conditioning conflicts with the same review's recommendation of universal-hash extraction. Seeded universal hashing can be an information-theoretic extractor. The leftover-hash lemma requires appropriate conditional min-entropy and an independent uniform seed, and bounds the distance even when the seed is public. [Leftover Hash Lemma, Revisited, definitions 2.1-2.2 and lemma 2.1](https://eprint.iacr.org/2011/088.pdf).

Correction: forbid relying solely on computational indistinguishability, a random-oracle heuristic, or a conditioner label to justify uniformity. Require the actual extractor theorem, source model, side-information model, seed assumptions and full-vault error accounting. Do not forbid hashing categorically. Also replace 'no defined content' with 'no demonstrated physical realization': a conditional theorem assuming ideal keys is meaningful even before physical feasibility is demonstrated.

### SR-08: Medium - increasing R is an unmeasured resource trade-off

Evidence: `DECISION_LOG.md:45-59`; `REVIEW_FINDINGS.md:234-240`.

The arithmetic for R=256 is correct, but the recommendation considers attacker bytes more than receiver work. Raising R from 8 to 256 permits 32 times as many durable reservations and MAC evaluations per targeted slot. The proposed reference MAC evaluates 8448 * 128 = 1,081,344 matrix entries per attempt; throughput is unmeasured. These are operation counts, not timing estimates.

Correction: keep 8 as an explicitly provisional baseline, or label 256 as equally provisional. Compare small synthetic runs at both values, measuring receiver work, reservation latency, lockouts and useful delivery. A malicious relay can suppress delivery regardless of R; a larger R is an availability trade-off for more limited injectors, not a delivery guarantee. Phase 1's small R=1..2 model does not require selecting a final production value first, provided it is parameterized and states its bounds.

### SR-09: Medium - installation tripwires overpromise copied-directory detection

Evidence: `REVIEW_FINDINGS.md:108`; `IMPLEMENTATION_PLAN.md:86`.

A random installation ID outside the ledger directory can detect some cross-installation copies. A copy elsewhere on the same installation still matches that ID, and separate copied directories may acquire different process locks. Thus 'a copied ledger directory is refused' is broader than the proposed mechanism.

Correction: specify the exact supported accident cases and lock identity. If same-installation copy detection is intended, design an installation registry/authorized-ledger binding and test it. Full-state rollback remains excluded. This should not become an implicit HARDENED claim.

### SR-10: Low - final-attempt and liveness amendments need narrower wording

Evidence: `REVIEW_FINDINGS.md:255-256`; `SPECIFICATION.md:125-128`, `SPECIFICATION.md:155`.

OPEN with count=R is a legitimate live state immediately after reserving the final allowed check. The proposed 'count R means lock' simplification must be restricted to recovery with no surviving live owner, or the Rth permitted check can be discarded.

The original liveness statement already assumes eventual delivery of a valid packet. Bounded retries do not contradict that conditional implication; they limit whether its premise occurs. Do not require unbounded retries to repair a contradiction that is not present. Define receipt/processing fairness and sufficient remaining attempts precisely.

### SR-11: Low - several claimed ambiguities are already resolved or outside current scope

Evidence: `REVIEW_FINDINGS.md:142`, `REVIEW_FINDINGS.md:161`, `REVIEW_FINDINGS.md:246`, `REVIEW_FINDINGS.md:232`.

- The spec explicitly permits L=0..1021. Empty payloads are already permitted; boundary tests remain useful.
- The project explicitly has two endpoints. Multi-peer lookup is a future-scope motivation for global epoch uniqueness, not a current multi-peer defect. Retaining retired-epoch tombstones is still useful to enforce local no-reimport rules.
- Both magic and version are fixed requirements. Rejecting a mismatch in either is sufficient; choosing one 'authoritative' field is unnecessary and must not weaken the other check.
- 'Gaps are never closed' should mean gaps are never synthesized or waited on indefinitely. A delayed valid packet can legitimately fill a previously visible gap.

## Disposition of Fable's 22 findings

| Finding | Second-review disposition |
|---|---|
| F-01 | Keep physical-entropy claim gate; repair blanket hash prohibition and distinguish conditional mathematics from realization (SR-07). |
| F-02 | Keep timing clarification and mandatory appropriate comparison API; neither Python nor another language alone establishes timing safety. Avoid asserting secret-dependent timing for an implementation that does not exist. |
| F-03 | Keep named journal/sync pair and fault tiers; correct lost-seal causal example and negative-control expectations (SR-05). |
| F-04 | Keep receiver rollback consequences; add history-aware evidence and narrow tripwire claims (SR-03, SR-09). Likeliest-failure ranking is judgment, not measured evidence. |
| F-05 | Keep explicit availability cost and local lock reporting; do not treat R=256 as validated (SR-08). |
| F-06 | Keep process/operation ownership and uncertain-send outcome contract. A per-start token does not replace ownership and state preconditions. |
| F-07 | Keep explicit ID generation/import rules; narrow multi-peer motivation (SR-11). |
| F-08 | Hold AM-08 pending a precise active-secrecy game and proof (SR-06). |
| F-09 | Keep RFC 3629, canonical parser and boundary vectors; correct empty-payload assertion (SR-11). |
| F-10 | Keep epoch lifecycle, uncertain outcomes and trace refinement; repair negative controls (SR-03, SR-04). Trace sampling is evidence, not refinement proof. |
| F-11 | Keep stronger primary-source provenance and appropriate common-knowledge literature. FLP is not false; it is a different impossibility result. |
| F-12 | Keep seed recycling out of v1. A worthwhile research direction, not a current correctness defect. |
| F-13 | Strengthen copy integrity and activation; correct pad-only corruption claim (SR-02). |
| F-14 | A declared cumulative domain is useful; a fixed lifetime ceiling is optional if every result reports its actual Q and delta. |
| F-15 | Keep explicit no-forward-secrecy limitation. Overwriting retained pads is not a baseline promise. |
| F-16 | Keep idempotent read contract; allow delayed packets to fill display gaps (SR-11). |
| F-17 | Keep receiver resource limits and logging bounds; evaluate jointly with R. |
| F-18 | Keep independent full vectors and byte-boundary vectors; retain both fixed wire checks (SR-11). |
| F-19 | Narrow recovery rule; remove unsupported liveness-contradiction claim (SR-10). |
| F-20 | Cursor is optional. Keep burn-first and correct weaker single-transaction comparison (SR-04). |
| F-21 | Keep explicit driver transaction contract and per-connection configuration tests. |
| F-22 | Core algebra, capacity arithmetic and lack of delivery-dependent allocation remain supported under assumptions. This is not implemented security assurance. |

## Recommendations on the requested owner decisions

| Decision | Recommendation and basis |
|---|---|
| D-05 R | Keep provisional 8 for now; model small parameterized R and compare 8/256 during later synthetic experiments. No measured basis for either final value. |
| D-07 lifetime Q | Define the accounting domain first. A 2^48 budget gives 2^-80 ideal authentication error, but needs conservative capacity accounting and entropy-error aggregation before it can be called enforced lifetime security. No global online counter is necessary if provisioning budgets bound total capacity. |
| D-13 timing | Keep verification leakage explicitly excluded for this research prototype; continue to report that assumption. No-response behavior is mitigation of one channel, not proof of no timing leakage. |
| D-14 crashes | Adopt named tiers; retain VM evidence and add deterministic persistence-fault controls. Do not run any VM shutdown as part of this review. |
| D-15 entropy | Block RESEARCH provisioning claims pending a reviewed source/extractor/error procedure. Allow conditional mathematics and synthetic TEST work. |
| D-03 seed reuse | Defer; preserve fresh per-slot seeds in v1. |
| D-16 opaque type | Removing it simplifies v1, but defining a byte-valued consumer is also coherent. It is a scope choice, not a security blocker by itself. |
| D-20 review gate | Correct the review and agree a narrow TEST-only modelling gate. A human cryptographic review remains necessary before promoting RESEARCH assurance. These two AI passes do not satisfy that human review. |

The final R value, physical source and hardware crash experiment do not all have to be completed before useful bounded modelling can occur. The model's assumptions, transition semantics and intended failure oracles do have to be fixed. Changing gate policy requires an explicit recorded owner decision; this review does not silently waive it.

Text amendments can close specification omissions. They cannot establish physical entropy, eliminate timing leakage, or demonstrate storage durability. Keep separate statuses for 'requirement specified', 'test implemented', 'evidence collected', and 'assumption remains'. Fable's statement that all four High findings can be closed with text should be read only in the first sense.

## Validation performed and limits

On 2026-12-01, on the Windows desktop, an in-memory PowerShell enumeration checked n=3, t=2: all 16 seeds, all 7 nonzero differences, and all 56 ordered distinct input pairs with all 4 masks. Every difference output occurred 4 times; every tag pair occurred 4 times. Zero failures. This supports the tiny algebra case only, not full-size packet interoperability, an adaptive theorem, implementation correctness or physical randomness.

Arithmetic independently recomputed: R=8 gives log2(bound)=-104.068431430676; R=256 gives -99.0684314306758; both-direction per-endpoint secret storage is 4,224,000,000 bytes; 2112/1021=2.06856023506366. These are derived values, not measured performance. Across two stored endpoint copies, physical secret storage doubles again; the spec correctly labels its figure per endpoint.

Reproduction: from the repository root, run `powershell -NoProfile -NonInteractive -File docs/review_checks.ps1`. Expected runtime is under a few seconds; no network, disk mutation, dependencies or secret material. Success is a PASS line for the tiny enumeration, a pad-only corruption demonstration, the arithmetic, and exit code 0. This is review evidence only and does not replace Phase 2's independent full-format vectors.

Primary-source checks on the same date: SQLite synchronous semantics and crash-testing method; QEMU cache semantics; Python sqlite3 transaction control; universal-hash extraction. Python documents that transaction behavior depends on the autocommit/isolation configuration, so the future implementation must explicitly choose and test it rather than rely on defaults. [Python sqlite3 transaction control](https://docs.python.org/3/library/sqlite3.html#transaction-control). I did not independently retrieve every paper in Fable's bibliography; its record-only citations remain unverified here.

No full protocol tests, formal model, power-loss experiment, physical-source assessment, hosted-model call, provisioning job, commit or push was performed. The only new files are this report and its small deterministic review-check script.
