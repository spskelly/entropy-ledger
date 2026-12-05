# Entropy Ledger: Decision Log

**Started:** 2026-12-01 | **Applies to:** SPECIFICATION.md v0.3-draft | **Owner rulings:** 2026-12-01 (D-03, D-05, D-07, D-13, D-14, D-15, D-16, D-18, D-20, D-21); 2026-12-05 (D-17, D-22 to D-28, applied in v0.3-draft) | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md; 2026-12-05 after FOURTH_REVIEW.md

Every design decision and every tunable value is recorded here with its value, units, the evidence behind it and what would change it. When a decision is reversed or a value retuned, the entry is updated in place and the earlier value and reason are kept. Supporting document: on any conflict `SPECIFICATION.md` governs (D-25).

Section 14 of the specification says its remaining unruled defaults are proposed engineering defaults. An entry is approved where its status says DECIDED with a date. Entries marked "Review: keep" or "Review: change" are reviewer recommendations that the owner has not ruled on separately, even where the specification reflects them.

**Status values**

- **Proposed (spec)**: taken from v0.1, not yet approved.
- **Review: keep**: reviewer recommends approving as is.
- **Review: change**: reviewer recommends a change; see the entry.
- **OPEN**: needs an owner decision; alternatives listed.
- **DECIDED** (with date): the owner has ruled. Earlier drafts of this key used "Approved / Rejected"; no entry uses those words.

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

- **What the table leaves out:** receiver work. A larger R permits proportionally more durable reservations and MAC evaluations per targeted slot (1,081,344 matrix entries per attempt in the reference MAC). Per-packet cost is the same at any R; R sets how much work an injector can force before the slot is permanently lost. In Phase 4 benchmarks (`evidence/PHASE4_REPORT.md`, using `int.bit_count()` Toeplitz + SQLite WAL+FULL on Windows 10 / Python 3.12.9 / SQLite 3.47.1):
  - Against a 200-packet spray (10 junk packets × 20 upcoming slots), `R = 8` took **360.16 ms** total (**19.44 ms** to lock 1 slot), locked **20/20 slots**, and delivered **0/20** useful messages.
  - Against the same 200-packet spray, `R = 256` took **534.63 ms** total (~2.67 ms per durable check; **569.05 ms** to lock 1 slot completely), locked **0/20 slots**, and delivered **20/20** useful messages.
  - `R = 8` remains the v1 baseline pending owner ruling to raise to `R = 256` (which moves the 1M-slot bound from `2^-104.1` to `2^-99.1` while eliminating low-volume slot-lockout DoS at modest per-check cost).
- **Reviewer recommendation (revised 2026-12-01):** keep 8 as provisional and compare 8 against 256 in Phase 4 on receiver work, reservation latency, lockouts and useful delivery.
- **Earlier recommendation, withdrawn:** raise to 256 now, on the grounds that the forgery bound barely moves and lockout becomes 32 times more expensive for the attacker. Withdrawn because it weighed attacker bytes only and had no measurement behind it (SECOND_REVIEW SR-08).
- **Constraint:** any value must keep the D-07 budget satisfied. R = 1 is unsafe for availability because an interrupted genuine receive would lock the slot. A malicious relay can suppress delivery at any R.
- **Affects:** spec sections 5.3 and 7.2. Does not block Phase 1: the model is parameterized and uses R = 1..2.

### D-06 One receiver worker
- **Status:** Review: keep
- **Reason:** removes per-slot concurrency from the receiver. Throughput is limited by one synchronous commit per attempt (F-17), which is acceptable for a research system.

### D-08 Python 3.12+ and SQLite
- **Status:** Review: keep, with conditions (updated 2026-12-05 under D-23 and AM-39)
- **Conditions:** no claim of constant-time execution or memory wiping (already in spec); explicit transaction control with no implicit transactions from the driver (F-21); single write-capable connection per process through a validating factory that sets and reads back `journal_mode` and `synchronous` as a durable pair (WAL with FULL or rollback journal with EXTRA) AND `PRAGMA foreign_keys = ON` (D-23, AM-39); all other connections read-only; OS-level exclusive process lock independent of the SQLite connection; explicit transaction cleanup/reset on commit errors; local filesystem only.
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
- **Status:** Review: keep, record rationale. Representing FREE and BURNED as a monotonic cursor per `(epoch_id, direction)` is optional (AM-18, AM-34).
- **Reason to keep:** with burn-first, no-reuse depends only on the burn committing before the secret is read. It does not depend on later steps being ordered correctly.
- **Cost:** a crash between burn and seal wastes one slot (2112 secret bytes). Measured in Phase 4 (`evidence/PHASE4_REPORT.md`, `crash_boundaries` scenario, 15% burn-before-seal crash rate over 15 seeds): 503 abandoned slots out of 1,389 burned (36.2% of burned slots wasted under heavy crash injection), raising median secret cost per accepted 100-byte payload byte from 21.12 to 33.72 bytes/byte with zero slot reuse.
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
- **Status:** DECIDED 2026-12-05 (confirmed; AM-07 in spec v0.2, tightened by AM-33 and AM-37 in v0.3).
- **Value:** 16 bytes from the OS random generator at provisioning; never from vault entropy; unique across all epochs an endpoint has ever activated or retired, with retired epochs kept as tombstones; import refused on collision with any ACTIVE or RETIRED epoch. Matched `(epoch_id, N, profile)` with complementary roles across a provisioned pair; `1 <= N <= 2^63 - 1`.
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
- **Update 2026-12-04 (no change of status; still held):** the third review found that the coupling proof did not define complete runs: a forged packet could pass on a slot the sender had not used, where the proof had defined no pad, and nothing was said about how the runs continue after the first forgery (THIRD_REVIEW TR-01). The proof was rewritten as a coupling shared only up to the bad event, with pads drawn at first read. The same review found a defect in the proof of Claim 5 (genuine replays were treated as forgery attempts; TR-02), which Claim 8 depends on through Claim 6; that proof was rewritten too. The statement and the bound are unchanged in both. Both rewrites are unreviewed. Two successive versions of this proof have now been found wanting by a later reviewer, which is a reason to hold, not to adopt.
- **Update 2026-12-05 (still held):** the fourth adversarial review (`FOURTH_REVIEW.md`) audited the rewritten Claims 5, 6 and 8 proofs. Their core mathematical arguments hold once S2/A5 and four formal tightenings (FR-01, FR-02, applied in AM-31, AM-32) are added. Claim 8 remains unadopted until reviewed by a qualified human cryptographer.
- **Would change it:** review of SECURITY_ARGUMENT Claims 5, 6 and 8 by a qualified human reviewer.

### D-22 How is "one construction per slot" enforced inside one process?
- **Status:** DECIDED 2026-12-05 (owner: adopt option (a), applied in spec v0.3 via AM-24 and AM-37).
- **Problem:** spec 7.1 step 3 says only the live allocating operation may construct, once. The only enforceable check in v0.2 was step 4's process-start token on the seal, which every operation in the process shares. Nothing mechanical stopped a second operation, or a retry by the same operation after a failed or uncertain seal, from reading the slot's secrets again and producing a second, different packet.
- **Adopted design (option a, tightened by AM-37):**
  - In-memory one-shot construction authority, plus a per-allocation operation identifier (`op_id`). The burn commit hands the allocating operation a capability for that slot. It is never persisted, logged, passed on, or minted from durable state (including after an uncertain burn or recovery); it is consumed before the first secret byte is read; nothing can renew it.
  - The burn transaction also writes a fresh `op_id` into the slot's row, and the seal transaction checks `BURNED`, `process_token`, `op_id`, and `epoch.status == ACTIVE` atomically.
  - On a definitely-failed seal commit, in-memory wire bytes are discarded and the slot is abandoned without retry.
  - S1 is restated over construction events. On the receiver side, `S5c` uses the dual one-shot receive-check authority bound to a live reservation so interrupted attempts are never reclaimed (AM-41).
- **Alternatives rejected:** (a') capability without `op_id`; (b) durable CONSTRUCTING state (extra synchronous commit for no additional safety); (c) rely on code review alone.
- **Affects:** spec 7.1, 9 (S1, S5c), 11 (R20); SECURITY_ARGUMENT A3.

### D-23 Durability settings on SQLite connections
- **Status:** DECIDED 2026-12-05 (owner: adopt option (a), applied in spec v0.3 via AM-25 and AM-39).
- **Problem:** SQLite's `synchronous` and `foreign_keys` pragmas belong to each connection rather than the database file. A check made once at startup on one connection does not protect a second connection opened later with default settings.
- **Adopted design (option a, tightened by AM-39):**
  - Exactly one write-capable SQLite connection per process, created by one factory that sets and reads back `journal_mode`, `synchronous` (as a required durable pair), and `PRAGMA foreign_keys = ON`, refusing to run on any mismatch. Every other connection is opened read-only.
  - Exclusive process ownership (R14) is enforced by an OS-level lock independent of the SQLite connection so connection close/reopen after uncertain commits never drops process exclusivity.
  - R06 covers in-process concurrent send callers serialized onto the single write connection; R15 is a low-level raw-connection SQLite transaction test bypassing the factory.
- **Alternative rejected:** (b) multiple write-capable connections validated at every call site.
- **Would change it:** a measured need for concurrent writers, which nothing in v1 has.
- **Affects:** spec 7, 11 (R06, R10, R14, R15, R21); D-08 conditions; plan Phase 3.

### D-24 When does epoch retirement take effect, and what may in-flight work do?
- **Status:** DECIDED 2026-12-05 (owner: adopt option (a), applied in spec v0.3 via AM-27 and AM-36).
- **Problem:** v0.2 required local, irreversible retirement without defining its linearization point, handling of in-flight send/receive/outbox work, or tombstone semantics.
- **Adopted design (option a, tightened by AM-36):**
  - Retirement is one durable transaction setting the epoch's status to `RETIRED`; that commit is the instant of effect and writes the tombstone (retained epoch row; no slot state deleted).
  - Serialized against **in-memory live operations** on the epoch: it may commit only when no live send is between burn and seal, no live receive is between reservation and outcome, and no new outbox dispatch is being initiated for that epoch. Serialization MUST NOT wait on durable `BURNED` or `OPEN` rows (which include abandoned/interrupted slots).
  - From the commit on, the endpoint performs no action for that epoch: no burn, construction, seal, new outbox transmission initiation, reservation, MAC check, or acceptance; every state-changing transaction also re-checks `epoch.status == ACTIVE` inside the transaction. Copies already handed to the transport or on the network before retirement are outside local control.
- **Alternatives rejected:** (b) inert after commit without serialization (allows secret reads after retirement commit); (c) continuing outbox retries after retirement.
- **Cost:** retirement can wait on at most one in-flight operation; a message sealed just before retirement may never be sent; independent local retirement lets a live sender keep spending slots that a retired receiver discards.
- **Affects:** spec 6, 7.1, 7.2, 9, 11 (R09, R18, R22).

### D-25 Which document governs when they disagree?
- **Status:** DECIDED 2026-12-05 (owner: adopt as recommended, applied in spec v0.3 via AM-28).
- **Rule:** `SPECIFICATION.md` at its current version is the sole normative document. `THREAT_MODEL.md` and `SECURITY_ARGUMENT.md` explain and justify it. `DECISION_LOG.md` records rulings and tunables. `IMPLEMENTATION_PLAN.md` describes execution. Review documents (`REVIEW_FINDINGS.md`, `SECOND_REVIEW.md`, `SECOND_REVIEW_FOLLOWUP.md`, `THIRD_REVIEW.md`, `FOURTH_REVIEW.md`) are historical records. A MUST or SHOULD in a supporting document has no independent force; on conflict `SPECIFICATION.md` governs and the supporting document is corrected.
- **Affects:** spec 1 and all supporting documents.

### D-26 Local endpoint role binding
- **Status:** DECIDED 2026-12-05 (raised in FOURTH_REVIEW FR-03; applied in spec v0.3 via AM-33).
- **Problem:** v0.2 required rejecting "role mismatch" at import without defining a local reference role independent of the imported package. Delivering the same role package (e.g., `alice`) to both endpoints would initialize both as role `A`, causing silent pad reuse on every slot.
- **Rule:** An endpoint's local role (`A` or `B`) is declared explicitly at endpoint initialization (e.g., `el init --role alice|bob ...`), persisted immutably in endpoint metadata independent of any single epoch, and verified (`package.role == endpoint.local_role`) on every epoch import, including the first. Provisioned packages for an epoch MUST share `(epoch_id, N, profile)` and have complementary roles (`A` and `B`).
- **Affects:** spec 4, 6, 7, 10, 11 (P02).

### D-27 Multi-epoch send selection and ordering
- **Status:** DECIDED 2026-12-05 (raised in FOURTH_REVIEW FR-04; applied in spec v0.3 via AM-34).
- **Problem:** Exhausting one send direction while the reverse receive direction still has slots requires two epochs to be `ACTIVE` simultaneously during replenishment. v0.2 defined cursors "per direction" and inbox order "within a direction" without multi-epoch semantics or send-epoch selection.
- **Rule:** Sender allocation state (including optional monotonic cursors) is tracked per `(epoch_id, direction)`. An endpoint has at most one designated default `send_epoch_id` (explicitly selected/switched by the local operator or overridden per call via `--epoch`), with no silent automatic rollover across active epochs. Receiver accepts any locally `ACTIVE` epoch and presents inbox order per `(epoch_id, direction)` with no cross-epoch total order.
- **Affects:** spec 6, 7, 7.1, 7.2, 10.

### D-28 Critical surfacing of `REJECTED_AUTHENTICATED_FORMAT`
- **Status:** DECIDED 2026-12-05 (raised in FOURTH_REVIEW FR-06; applied in spec v0.3 via AM-36).
- **Problem:** Because sender and receiver share the exact same frame validation function, `REJECTED_AUTHENTICATED_FORMAT` cannot happen under honest operation with matching vaults; it signals a cryptographic forgery (`F`), post-import pad corruption, or peer compromise/bug. v0.2 only required surfacing `LOCKED` and failed-attempt counts.
- **Rule:** Any transition to `REJECTED_AUTHENTICATED_FORMAT` MUST be surfaced immediately to the local user as a critical security anomaly (distinct from `LOCKED`) with a recommendation to inspect and retire the epoch. The slot becomes terminal with no inbox insertion; epoch retirement remains an explicit local action rather than an implicit side effect so receiver state transitions stay simple and predictable.
- **Affects:** spec 7.2, 11 (X01).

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
| Lifetime Q | no fixed ceiling | non-genuine MAC checks over a stated accounting domain | D-07 (decided 2026-12-01); defined in SECURITY_ARGUMENT 1.1 | Each published bound states its own Q |
| N | `1 <= N <= 2^63 - 1` | slots per direction | D-17, AM-37 (`10^6` is the spec's worked example) | Bounded range; per-epoch parameter |
