# Entropy Ledger: Decision Log

**Started:** 2026-12-01 | **Applies to:** SPECIFICATION.md v0.1-draft and v0.2-draft | **Owner rulings:** 2026-12-01 (D-03, D-05, D-07, D-13, D-14, D-15, D-16, D-18, D-20, D-21) | **Revised:** 2026-12-01 after SECOND_REVIEW.md (D-05, D-07, D-12, D-14, D-15, D-16, D-17, D-20; D-21 added)

Every design decision and every tunable value is recorded here with its value, units, the evidence behind it and what would change it. When a decision is reversed or a value retuned, the entry is updated in place and the earlier value and reason are kept.

Section 14 of the specification says its decisions are "proposed engineering defaults, not user-approved requirements". Nothing below is approved until the owner marks it so.

**Status values**

- **Proposed (spec)**: taken from v0.1, not yet approved.
- **Review: keep**: reviewer recommends approving as is.
- **Review: change**: reviewer recommends a change; see the entry.
- **OPEN**: needs an owner decision; alternatives listed.
- **Approved** / **Rejected**: owner has decided (none yet).

Finding and amendment IDs refer to REVIEW_FINDINGS.md.

## Decisions carried from the specification

### D-01 Two endpoints only
- **Status:** Review: keep
- **Reason:** The no-agreement property (F-22) depends on each direction having exactly one sender. Groups or multiple devices would need shared mutable state and therefore coordination.
- **Would change it:** a separate design for multi-device, with its own threat model.

### D-02 Fixed 1024-byte plaintext frame, 1072-byte packet
- **Status:** Review: keep
- **Value:** 1024 bytes frame, 1021 bytes maximum payload, 1072 bytes on the wire.
- **Reason:** Fixed length hides message length up to one frame and removes length parsing from the unauthenticated path.
- **Evidence:** none measured. The size is a placeholder; no data on typical message length has been considered. A 100-byte message costs 2112 secret bytes.
- **Would change it:** Phase 4 entropy-per-payload-byte measurements on a realistic message length distribution.

### D-03 Toeplitz authentication with a fresh seed per slot
- **Status:** DECIDED 2026-12-01 (owner, as recommended): fresh seed per slot in v1. Seed recycling stays an open research item.
- **Value:** n = 8448 input bits, 8575 seed bits per slot (1072 bytes stored, last bit unused).
- **Reason:** Exact 2^-128 per-attempt bound with a short proof; slots are fully independent, so any failure is confined to one slot.
- **Alternative:** one seed per direction per epoch with a fresh 16-byte mask per slot (F-12). Secret cost falls from 2112 to 1040 bytes per slot. Requires a different multi-attempt analysis and makes seed leakage epoch-wide.
- **Would change it:** a reviewed proof for the recycled-key variant under this protocol's verification interface.

### D-04 Tag length
- **Status:** Review: keep
- **Value:** t = 128 bits.
- **Reason:** per-attempt forgery probability 2^-128, which leaves room for large attempt budgets (see D-05, D-07).

### D-05 Verification attempts per receive slot (R)
- **Status:** DECIDED 2026-12-01 (owner, as recommended): keep 8 as a provisional baseline; compare against 256 in Phase 4.
- **Spec value:** 8 attempts per slot, counting every attempt including the genuine packet and interrupted attempts.
- **Evidence for 8:** none stated in the spec. No value has a measured basis yet.
- **Trade-off (N = 10^6 slots per direction, two directions):**

| R | Forgery bound | Junk traffic to lock one slot | To lock one direction |
|---:|---:|---:|---:|
| 8 | 2^-104.1 | 8.6 kB | 8.6 GB |
| 256 | 2^-99.1 | 274 kB | 274 GB |
| 65,536 | 2^-91.1 | 70 MB | 70 TB |

- **What the table leaves out:** receiver work. A larger R permits proportionally more durable reservations and MAC evaluations per targeted slot (1,081,344 matrix entries per attempt in the reference MAC). Per-packet cost is the same at any R; R sets how much work an injector can force before the slot is permanently lost. Receiver throughput is unmeasured.
- **Reviewer recommendation (revised 2026-12-01):** keep 8 as provisional and compare 8 against 256 in Phase 4 on receiver work, reservation latency, lockouts and useful delivery.
- **Earlier recommendation, withdrawn:** raise to 256 now, on the grounds that the forgery bound barely moves and lockout becomes 32 times more expensive for the attacker. Withdrawn because it weighed attacker bytes only and had no measurement behind it (SECOND_REVIEW SR-08).
- **Constraint:** any value must keep the D-07 budget satisfied. R = 1 is unsafe for availability because an interrupted genuine receive would lock the slot. A malicious relay can suppress delivery at any R.
- **Affects:** spec sections 5.3 and 7.2. Does not block Phase 1: the model is parameterized and uses R = 1..2.

### D-06 One receiver worker
- **Status:** Review: keep
- **Reason:** removes per-slot concurrency from the receiver. Throughput is limited by one synchronous commit per attempt (F-17), which is acceptable for a research system.

### D-08 Python 3.12+ and SQLite
- **Status:** Review: keep, with conditions
- **Conditions:** no claim of constant-time execution or memory wiping (already in spec); explicit transaction control with no implicit transactions from the driver (F-21); journal mode and synchronous setting fixed as a pair, WAL with FULL or rollback journal with EXTRA, because FULL alone is not durable in rollback-journal mode per sqlite.org (REVIEW_FINDINGS 5.3), and checked at startup (AM-03); local filesystem only.
- **Would change it:** a requirement to make timing claims, which Python cannot support.

### D-09 No acknowledgements in v1
- **Status:** Review: keep
- **Reason:** keeps the protocol free of any network input to sender state.
- **Cost, to be stated in the spec:** the sender cannot learn that a slot was locked or a message lost, so entropy can be spent with nothing delivered (F-05).

### D-10 No backup or restore of an active vault or ledger
- **Status:** Review: keep, and strengthen with accident tripwires (AM-04)
- **Reason:** restore is rollback. Rollback at the sender causes pad reuse; at the receiver it voids the attempt bound and replay protection (F-04).

### D-11 No hardware in the baseline
- **Status:** Review: keep
- **Consequence:** rollback is undetectable; this is a stated limitation, not a mitigated risk.

### D-12 Sender uses two transactions: burn, then seal
- **Status:** Review: keep, record rationale. Representing FREE and BURNED as a cursor is optional (AM-18).
- **Reason to keep:** with burn-first, no-reuse depends only on the burn committing before the secret is read. It does not depend on later steps being ordered correctly.
- **Cost:** a crash between burn and seal wastes one slot (2112 secret bytes). To be measured in Phase 4.
- **Alternative rejected:** a single transaction covering allocate, construct and outbox insert. It wastes nothing, but a crash after construction and before commit frees the slot again and the next allocation constructs a second packet under the same secrets. That violates S1, which counts seals never transmitted. It preserves only the weaker property that no two ciphertexts are exposed, and only if emit-after-commit ordering is perfect.
- **Correction (2026-12-01):** the first version of this entry called the alternative "equally safe under the stated model". That was wrong with respect to S1 (SECOND_REVIEW SR-04).

### D-19 Used pads are retained on disk
- **Status:** Review: keep for v1 as a documented limitation (F-15)
- **Consequence:** no forward secrecy of any kind.

## New decisions raised by the review

### D-07 Lifetime verification attempt budget
- **Status:** DECIDED 2026-12-01 (owner, as recommended): no fixed ceiling yet. Every published bound states its accounting domain, Q and delta (spec v0.2 section 5.3). A ceiling of 2^48 remains available once the domain is defined.
- **Question:** what is the largest Q, over every pair and epoch the system will ever have, that the published bound should cover?
- **Reviewer recommendation (revised 2026-12-01):** first define the accounting domain (which pairs, epochs and endpoints are counted, and how delta from each vault is added up). A ceiling of 2^48 attempts would then give 2^-80 before adding delta; at R = 8 that covers about 3.5 * 10^13 receive slots. No online global counter is needed if provisioning budgets bound total capacity. A fixed ceiling is optional provided every reported result states its own Q and delta.
- **Why it matters:** without a stated domain, the figure 2^-104.1 describes one epoch of one pair and nothing else (F-14).

### D-13 Scope of timing in the threat model
- **Status:** DECIDED 2026-12-01 (owner, as recommended): network schedule in scope; receiver verification timing out of scope as an unmitigated limitation (spec v0.2 section 2).
- **Options:** (a) network schedule in scope, receiver verification timing out of scope and stated as an unmitigated limitation; (b) verification timing in scope, which Python cannot satisfy and would force a different implementation language for the primitive.
- **Reviewer recommendation:** (a). See F-02, AM-02.

### D-14 Supported crash set
- **Status:** DECIDED 2026-12-01 (owner, as recommended): option (b), two tiers (spec v0.2 section 7.3).
- **Options:** (a) process kill only; (b) process kill fully tested, plus OS crash and power loss on flush-honoring storage, with evidence from a deterministic fault-injecting storage layer (negative control must fail) and partial evidence from VM hard-stop tests (a surviving negative control there is inconclusive).
- **Reviewer recommendation:** (b). Option (a) would leave the configuration the safety argument depends on with no evidence at all (F-03).
- **Revised 2026-12-01:** the fault-injecting layer was added and the VM evidence downgraded to partial, because a guest hard stop does not necessarily destroy host-cached data (SECOND_REVIEW SR-05). No VM is to be stopped without a preview and go-ahead.
- **Affects:** Phase 1 model (crash actions), Phase 4 harness, spec 7.3 and 11.

### D-15 Entropy conditioning for the RESEARCH profile
- **Status:** DECIDED 2026-12-01 (owner, as recommended): AM-01 adopted in spec v0.2 section 2. The extractor design itself is deferred to Phase 5.
- **Decision needed now:** adopt AM-01, so that RESEARCH cannot be claimed until a source model, an information-theoretic extractor and a vault-wide delta are documented. Conditional mathematics and synthetic TEST work are not blocked. AM-01 does not forbid hashing as such; it forbids resting uniformity on a computational or heuristic argument (revised after SECOND_REVIEW SR-07).
- **Decision needed in Phase 5:** which source, which extractor, where the extractor seed comes from, and what raw-to-output ratio that implies.

### D-16 Frame type 2 (opaque data)
- **Status:** DECIDED 2026-12-01 (owner, as recommended): type 2 removed from v1.
- **Options:** remove from v1; or define its delivery.
- **Reviewer recommendation:** remove. An undefined type is one more way for sender and receiver to disagree (F-09). This is a scope choice; defining a byte-valued consumer would also be coherent, and neither option is a security blocker.

### D-17 epoch_id generation
- **Status:** Review: change (AM-07)
- **Proposal:** 16 bytes from the OS random generator at provisioning; never from vault entropy; unique across all epochs an endpoint has imported, with retired epochs kept as tombstones; import refused on collision.
- **Reason, narrowed 2026-12-01:** enforcing the no-reimport rule. Lookup across several peers is a future-scope reason only, since the project is two endpoints (SECOND_REVIEW SR-11).

### D-18 Location of project documents
- **Status:** DECIDED 2026-12-01: documents stay in docs/; spec v0.2 section 10 changed to match. Note: the owner ruled "all as recommended" and no recommendation had been stated for this item, so this is the reviewer's reading and is open to reversal.
- **Observation:** spec section 10 places SPECIFICATION.md, THREAT_MODEL.md and SECURITY_ARGUMENT.md at the repository root. The specification was committed under docs/, so the Phase 0 documents were written beside it in docs/. Either the layout in section 10 or the file locations should change so they agree.

### D-20 Does the Phase 0 review satisfy the exit condition?
- **Status:** DECIDED 2026-12-01 (owner, as recommended): no. Phase 1 modelling and TEST work may proceed; human cryptographic review is required before any RESEARCH claim (spec v0.2 section 13).
- **Facts:** the review in REVIEW_FINDINGS.md was done by an AI assistant in one session, by hand, with no execution. It found no error in the core mathematics and four High findings about assumptions and evidence.
- **Options:** (a) treat it as a first pass and seek a human cryptographer for the construction and bound before RESEARCH claims, while letting Phase 1 modelling proceed; (b) require outside review before any further phase; (c) accept it as sufficient for a research POC that handles no real traffic.
- **Reviewer recommendation:** (a).
- **Update 2026-12-01:** a second AI review (SECOND_REVIEW.md) found one factual error and several wrong test expectations in the first, all now corrected. Two AI passes still do not amount to human cryptographic review. The second review recommends agreeing a narrow TEST-only modelling gate; changing the gate policy needs an explicit owner decision recorded here.

### D-21 Adopt the active-secrecy statement in the specification (AM-08)?
- **Status:** DECIDED 2026-12-01 (owner, as recommended): hold. Spec v0.2 keeps the passive-secrecy statement and points to Claim 8 as unadopted.
- **Facts:** the first version of SECURITY_ARGUMENT Claim 8 stated the bound Q / 2^128 + 2 delta with a proof that supported only twice the first term. A coupling proof for the stated bound has since been written out. It is unreviewed.
- **Recommendation:** keep the spec's narrower passive-secrecy statement and the authentication bound until Claim 8 has been checked by a qualified reviewer.

## Tunable values at a glance

| Name | Value | Units | Basis | Placeholder? |
|---|---:|---|---|---|
| Frame size | 1024 | bytes | D-02 | Yes, unmeasured |
| Max payload L | 1021 | bytes | frame minus 3-byte frame header | Derived |
| Packet size | 1072 | bytes | 32 + 1024 + 16 | Derived |
| Tag length t | 128 | bits | D-04 | No |
| Authenticated input n | 8448 | bits | (32 + 1024) * 8 | Derived |
| Seed bits used | 8575 | bits | n + t - 1 | Derived |
| Secret bytes per slot | 2112 | bytes | 1024 + 1072 + 16 | Derived; depends on D-03 |
| R | 8 | attempts per slot | D-05 | Yes, provisional; to be measured against 256 |
| Lifetime Q | unset | attempts | D-07 | OPEN |
| N | not fixed | slots per direction | 10^6 is the spec's worked example only | Example |
