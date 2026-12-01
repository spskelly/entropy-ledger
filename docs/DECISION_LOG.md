# Entropy Ledger: Decision Log

**Started:** 2026-12-01 | **Applies to:** SPECIFICATION.md v0.1-draft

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
- **Status:** Review: keep for v1. Seed recycling is OPEN as a research item.
- **Value:** n = 8448 input bits, 8575 seed bits per slot (1072 bytes stored, last bit unused).
- **Reason:** Exact 2^-128 per-attempt bound with a short proof; slots are fully independent, so any failure is confined to one slot.
- **Alternative:** one seed per direction per epoch with a fresh 16-byte mask per slot (F-12). Secret cost falls from 2112 to 1040 bytes per slot. Requires a different multi-attempt analysis and makes seed leakage epoch-wide.
- **Would change it:** a reviewed proof for the recycled-key variant under this protocol's verification interface.

### D-04 Tag length
- **Status:** Review: keep
- **Value:** t = 128 bits.
- **Reason:** per-attempt forgery probability 2^-128, which leaves room for large attempt budgets (see D-05, D-07).

### D-05 Verification attempts per receive slot (R)
- **Status:** OPEN. Review: change.
- **Spec value:** 8 attempts per slot, counting every attempt including the genuine packet and interrupted attempts.
- **Evidence for 8:** none stated in the spec.
- **Trade-off (N = 10^6 slots per direction, two directions):**

| R | Forgery bound | Junk traffic to lock one slot | To lock one direction |
|---:|---:|---:|---:|
| 8 | 2^-104.1 | 8.6 kB | 8.6 GB |
| 256 | 2^-99.1 | 274 kB | 274 GB |
| 65,536 | 2^-91.1 | 70 MB | 70 TB |

- **Reviewer recommendation:** 256. The forgery bound barely moves and silent lockout becomes 32 times more expensive. The counter fits in the same column.
- **Constraint:** any value must keep the D-07 lifetime budget satisfied. R = 1 is unsafe for availability because an interrupted genuine receive would lock the slot.
- **Affects:** Phase 1 model constant (model uses R = 1..2 regardless), spec sections 5.3 and 7.2.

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
- **Status:** Review: keep, record rationale; change the representation to a cursor (AM-18)
- **Reason to keep:** with burn-first, no-reuse depends only on the burn committing before the secret is read. It does not depend on later steps being ordered correctly.
- **Cost:** a crash between burn and seal wastes one slot (2112 secret bytes). To be measured in Phase 4.
- **Alternative rejected by reviewer:** a single transaction covering allocate, construct and outbox insert. Equally safe under the stated model and wastes nothing, but makes no-reuse depend on the emit-after-commit ordering as well.

### D-19 Used pads are retained on disk
- **Status:** Review: keep for v1 as a documented limitation (F-15)
- **Consequence:** no forward secrecy of any kind.

## New decisions raised by the review

### D-07 Lifetime verification attempt budget
- **Status:** OPEN
- **Question:** what is the largest Q, over every pair and epoch the system will ever have, that the published bound should cover?
- **Reviewer recommendation:** 2^48 attempts, giving a lifetime forgery bound of 2^-80 before adding delta. At R = 256 this covers about 10^12 receive slots, far beyond anything provisionable.
- **Why it matters:** without a ceiling, the figure 2^-104.1 describes one epoch of one pair and nothing else (F-14).

### D-13 Scope of timing in the threat model
- **Status:** OPEN
- **Options:** (a) network schedule in scope, receiver verification timing out of scope and stated as an unmitigated limitation; (b) verification timing in scope, which Python cannot satisfy and would force a different implementation language for the primitive.
- **Reviewer recommendation:** (a). See F-02, AM-02.

### D-14 Supported crash set
- **Status:** OPEN
- **Options:** (a) process kill only; (b) process kill fully tested, plus OS crash and power loss on flush-honoring storage with partial evidence from VM hard-stop tests and a synchronous-off negative control.
- **Reviewer recommendation:** (b). Option (a) would leave the configuration the safety argument depends on with no evidence at all (F-03).
- **Affects:** Phase 1 model (crash actions), Phase 4 harness, spec 7.3 and 11.

### D-15 Entropy conditioning for the RESEARCH profile
- **Status:** OPEN; design deferrable to Phase 5
- **Decision needed now:** adopt AM-01, so that RESEARCH cannot be claimed until a source model, an information-theoretic extractor and a vault-wide delta are documented.
- **Decision needed in Phase 5:** which source, which extractor, where the extractor seed comes from, and what raw-to-output ratio that implies.

### D-16 Frame type 2 (opaque data)
- **Status:** OPEN
- **Options:** remove from v1; or define its delivery.
- **Reviewer recommendation:** remove. An undefined type is one more way for sender and receiver to disagree (F-09).

### D-17 epoch_id generation
- **Status:** Review: change (AM-07)
- **Proposal:** 16 bytes from the OS random generator at provisioning; never from vault entropy; unique across all epochs an endpoint has imported; import refused on collision.

### D-18 Location of project documents
- **Status:** Review: note
- **Observation:** spec section 10 places SPECIFICATION.md, THREAT_MODEL.md and SECURITY_ARGUMENT.md at the repository root. The specification was committed under docs/, so the Phase 0 documents were written beside it in docs/. Either the layout in section 10 or the file locations should change so they agree.

### D-20 Does the Phase 0 review satisfy the exit condition?
- **Status:** OPEN
- **Facts:** the review in REVIEW_FINDINGS.md was done by an AI assistant in one session, by hand, with no execution. It found no error in the core mathematics and four High findings about assumptions and evidence.
- **Options:** (a) treat it as a first pass and seek a human cryptographer for the construction and bound before RESEARCH claims, while letting Phase 1 modelling proceed; (b) require outside review before any further phase; (c) accept it as sufficient for a research POC that handles no real traffic.
- **Reviewer recommendation:** (a).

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
| R | 8 | attempts per slot | D-05 | Yes, OPEN |
| Lifetime Q | unset | attempts | D-07 | OPEN |
| N | not fixed | slots per direction | 10^6 is the spec's worked example only | Example |
