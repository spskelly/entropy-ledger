# Entropy Ledger
## Protocol and research implementation specification
**Version:** 0.2-draft | **Status:** Proposed, not audited or implemented. Revised after two AI reviews; no human cryptographic review yet | **Date:** 2026-12-01

Changes from v0.1 are listed in section 16. Supporting documents: THREAT_MODEL.md, SECURITY_ARGUMENT.md, REVIEW_FINDINGS.md, SECOND_REVIEW.md, DECISION_LOG.md, IMPLEMENTATION_PLAN.md.

## 1. Purpose and scope

Demonstrate pairwise asynchronous messaging whose content confidentiality and bounded authentication security do not rely on computational hardness, and whose key-use safety does not require agreement about remote delivery. The research contribution is the integration of established cryptographic primitives with crash-safe local state, adversarial transport, and reproducible verification, not a new cipher or a solution to the Two Generals impossibility theorem.

Normative terms MUST, MUST NOT, SHOULD and MAY indicate implementation requirements. This specification is for a research POC only. Production use is out of scope until independent cryptographic review, implementation review, entropy validation and storage assurance have been completed.

### 1.1 Success criteria
- Two independently running clients exchange authenticated text over an untrusted relay after offline provisioning.
- No original encryption or authentication operation repeats a slot, including after supported crashes and concurrent requests.
- Loss, duplication, reordering, corruption, delay and partition cannot induce key reuse or unauthenticated acceptance (except the stated mathematical forgery bound).
- A valid packet can be accepted out of order within the finite vault and inserted into the durable inbox at most once.
- Exhaustion, inconsistent state and unsupported recovery fail closed.
- Formal model, executable tests, negative controls and experiment outputs are reproducible from a tagged revision.

### 1.2 Non-goals
Global identity discovery, public signatures, anonymous routing, multi-device synchronization, group messaging, infinite key replenishment, guaranteed delivery, guaranteed mutual knowledge, exactly-once external effects, protection from a fully compromised endpoint, undetectable whole-device rollback in software-only mode, and certified secure erasure. No blockchain, PKI, KDF, PRNG expansion or online agreement is required by the core protocol.

## 2. Threat model and assurance profiles

The adversary may record all traffic indefinitely, have unbounded computational power, control the relay, inject arbitrary packets, selectively drop/delay/reorder/duplicate packets, and observe the network-visible timing of packet transmission, sizes, headers and any exposed verification outcomes. The adversary does not initially know the vault secrets or control the trusted endpoint processes, provisioning environment or persistence mechanism. Physical compromise, malicious OS, side channels, entropy-source compromise and full-state rollback are outside the baseline model. Do not equate those exclusions with mitigations.

Timing is split in two. The network schedule (when packets are sent and when replies appear) is in scope and is not hidden. The fine-grained timing of tag verification and decryption at the receiver is one of the excluded side channels: the reference implementation is Python and cannot control it. This is an unmitigated limitation, not a mitigation, and the forgery bound in section 5.3 is conditional on the adversary learning at most one bit per verification attempt (whether the tag check passed). The receiver MUST NOT send any network-visible response to any received packet; this removes one channel and proves nothing about the others.

| Profile | Entropy | Persistence | Allowed claim |
|---|---|---|---|
| TEST | Deterministic fixture or OS CSPRNG | Ordinary test DB | Functional behavior only |
| RESEARCH | Physical entropy with a documented source model and an information-theoretic extractor (requirements below) | Single trusted local DB, durable transactions | Conditional information-theoretic argument under model |
| HARDENED (future) | Validated physical source | Independent anti-rollback mechanism and reviewed key custody | Additional claims only after verification |

A hardware random number generator is not automatically a proof of uniformity or independence. Statistical tests can reject some defects but cannot establish perfect entropy. If the joint key distribution is at statistical distance delta from ideal, any ideal-world event bound worsens by at most delta, assuming the distance is defined over the full relevant secret material and adversary side information. No computational expander may silently substitute for fresh randomness in RESEARCH mode.

The RESEARCH profile MUST NOT be entered, and no RESEARCH claim made, until a reviewed provisioning document specifies: the physical source; a lower bound on its min-entropy with the physical justification for it; the adversary's assumed side information about the source; an information-theoretic extractor with its theorem and proved error; where the extractor seed comes from and why it is independent of the source; and the resulting delta for the whole vault, summed over all extracted blocks. Uniformity MUST NOT be justified by computational indistinguishability, by a random-oracle heuristic, or by a conditioner's name or certification alone. Hashing as such is not forbidden: a seeded universal hash used as an extractor satisfies this requirement when its theorem's conditions are met. Passing statistical test suites is a rejection filter only and contributes nothing to delta. The conditional mathematics of section 5.3 and all TEST-profile work do not depend on this document existing.

## 3. Architecture and trust boundaries

Offline provisioner creates matched copies of a pairwise vault. Each vault contains two disjoint directional reserves (A→B and B→A). Each direction has exactly one sending authority and one receiver. Each endpoint stores its own durable ledger, outbox and inbox. The relay stores opaque packets and is not authoritative for delivery, identity, key state or time.

Use Python 3.12+, SQLite on local storage, pytest, Hypothesis, TLA+/TLC and a standard-library HTTP relay or in-process transport adapter. No production security claim about Python constant-time execution or memory wiping. Keep core dependency count small. The UI is a later demonstration, not part of the trusted protocol core.

## 4. Wire protocol v1

All integers unsigned big-endian. Exact fixed packet size: 1,072 bytes. No variable-length outer encoding, optional fields or compression. Reject unknown versions; never downgrade.

| Offset | Bytes | Field | Rules |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII EL01 |
| 4 | 1 | version | 1 |
| 5 | 1 | direction | 0=A→B, 1=B→A |
| 6 | 2 | reserved | zero |
| 8 | 16 | epoch_id | public provisioning identifier; uniqueness rule below |
| 24 | 8 | slot_index | 0 through N-1 |
| 32 | 1024 | ciphertext | XOR of fixed plaintext frame and slot pad |
| 1056 | 16 | tag | one-time universal-hash authenticator |

The 32-byte header and 1,024-byte ciphertext form the exact authenticated input X (1,056 bytes, 8,448 bits). Header is public; it binds epoch, direction and slot to ciphertext. No implicit routing fields may change interpretation. A receiver MUST verify expected direction, locally provisioned epoch and slot range before looking up any key. An epoch identifier is not a secret. It is a public lookup label whose only security role is that it is bound into the authenticated header. It MUST be 16 bytes drawn from the operating system's random generator at provisioning time, MUST NOT be taken from vault entropy, and MUST be unique across every epoch an endpoint has ever imported, including retired epochs, whose identifiers are retained as tombstones. Import MUST be refused on collision.

Magic and version are both fixed values. A mismatch in either is rejected, and neither check may be relaxed in favor of the other. The transport MUST carry exactly 1,072 bytes per packet with no transformation, and length is checked before any other field.

Plaintext frame (1,024 bytes): byte 0 type (1=text; type 2 "opaque data" from v0.1 is removed from v1); bytes 1–2 payload length L (0..1021); bytes 3..(3+L-1) payload; remaining bytes zero. Type 1 requires well-formed UTF-8 as defined by RFC 3629: no surrogate code points, no overlong encodings, maximum U+10FFFF. NUL and every other scalar value are permitted, no normalization is applied, and an empty payload (L = 0) is legal. The sender's pre-allocation validation and the receiver's parser MUST be the same function, so that a frame an honest sender accepts can never be rejected after authentication. Reject other types and noncanonical padding after authentication. No fragmentation in v1. Future ACK/control messages must receive their own directional slots and are never necessary for cryptographic safety. Packet identifiers are (epoch_id, direction, slot_index).

## 5. Cryptographic construction

### 5.1 Slot layout

For each direction and index, provision 2,112 independent random bytes:

| Field | Bytes | Use |
|---|---:|---|
| P | 1024 | plaintext OTP |
| S | 1072 | Toeplitz matrix seed, first 8575 bits used |
| B | 16 | independent 128-bit tag mask |

The last bit of S is ignored. Bits are numbered MSB-first in each byte; all vectors use this convention. No secret bits overlap across fields, slots, directions or epochs. Never derive one reserve from another. The layout intentionally favors a simple exact security bound over compact authentication key material.

### 5.2 Encryption and authentication

Let n=8448, t=128. Let s[0..n+t-2] be the first 8575 bits of S. Define binary Toeplitz matrix T with t rows and n columns by T[i,j] = s[n-1+i-j]. All matrix operations are over GF(2). For a plaintext frame M and header H:

1. C = M XOR P.
2. X = bits(H || C).
3. tag = T X XOR bits(B), encoded MSB-first as 16 bytes.
4. Emit H || C || tag only after durable outbox commit.

Receiver recomputes tag over the exact received H || C, MUST compare using a constant-time comparison API (one is always available in the Python standard library), and only then decrypts. The reference implementation SHOULD start with direct bit-matrix multiplication; an optimized implementation must match it bit-for-bit. Never use HMAC, AES-GCM, SHA-derived pads or conventional Poly1305 as an unnoticed replacement for this construction.

### 5.3 Security argument and limits

For uniform independent P, C is uniform for every fixed-length M. For uniform independent B, the tag is uniform conditional on X and T. Thus the packet content offers perfect secrecy conditional on public header and traffic schedule, with no later secret disclosure and no plaintext-dependent side channels. Traffic existence, endpoint identifiers, counts, slot indices, and application responses are not hidden. Plaintexts need not themselves be uniformly distributed.

For any nonzero difference vector D, T D is uniform over 128-bit vectors: choose the first nonzero column of D and solve successive rows for 128 distinct seed bits, with other bits fixed. Therefore the masked Toeplitz family is strongly universal: for distinct inputs the pair of tags is independently uniform. A single blind injection or substitution after seeing one genuine tag has probability 2^-128 of passing verification in the ideal model. Replaying the genuine packet is not a forgery. Authentication is probabilistic, not absolute; shared-key holders can impersonate each other and cannot establish public nonrepudiation.

Receiver permits at most R=8 verification attempts per slot, counting all attempted MAC checks, including interrupted attempts. R=8 is a provisional baseline with no measured basis; it is to be compared against R=256 in Phase 4 on receiver work, reservation latency, lockouts and useful delivery (DECISION_LOG D-05). Under the assumed observable accept/reject interface, one genuine tag per slot and independent secrets, a first-success union bound over counterfactual rejection paths gives P(any successful forgery) <= Q/2^128, where Q is the maximum total number of adversarial verification attempts over all relevant slots. For N slots per direction and two directions, Q <= 16N. For N=1,000,000 this is about 2^-104.1. Q is a maximum fixed in advance and enforced by R and by the number of slots provisioned; it is not the count realized in a particular run. The figure above covers one epoch of one pair. Any published bound MUST state its accounting domain (which pairs, epochs and endpoints are counted), the Q for that domain, and the delta contributed by each vault in it. No online global counter is required when provisioning budgets bound total capacity. A rigorous review must validate the adaptive and compositional argument before claiming a proof for the implemented protocol. The protocol cannot offer confidentiality after a successful forgery and arbitrary application-dependent feedback without further analysis; report the bound and separate passive secrecy from active security. A statement of secrecy against an active adversary, with a proof, is drafted as SECURITY_ARGUMENT.md Claim 8; it is not adopted here until that proof has been reviewed (DECISION_LOG D-21).

Everything in this section assumes both endpoints hold bit-identical vault copies. The tag is computed from S and B over the header and ciphertext, and does not cover the pad. If the two copies of P differ, the packet still authenticates and the receiver accepts a frame that differs from the one sent. Section 6 therefore requires an integrity check of both complete packages.

### 5.4 Test vectors

Commit independently produced vectors for bit order, Toeplitz orientation, XOR and tag. Tiny hand-checkable example (n=3,t=2): s=1011 gives T=[[1,0,1],[1,1,0]]; X=110 gives TX=10; mask=01 gives tag=11. Add a mid-size hand-checkable vector (for example n=24, t=16) that crosses byte boundaries and exercises tag byte order. Add plaintext-frame boundary vectors: L = 0, 1 and 1021, a multi-byte character ending at the last payload byte, and one vector for each class of invalid UTF-8. Add complete v1 packet vectors from a second independent implementation before interoperability claims. Do not generate both expected and actual values using the same function.

## 6. Provisioning and vault custody

Provisioner creates two role-specific packages containing identical directional secrets and a manifest (format version, epoch, role, slot count, sizes, profile, source provenance). A and B physically receive their packages using a trusted process. Both complete packages MUST be verified against the same original manifest by a private integrity check covering P, S and B and their layout. The check values stay inside the secret packages and are never exported, published or logged. The check detects accidental corruption only; it is not information-theoretic authentication, does not detect malicious replacement, and is not a substitute for trusted transfer. It is required because a corrupted pad does not fail closed (section 5.3). Corruption of a vault after import is outside the baseline model unless a later revision adds a check on read.

Activation spans two stores and cannot be made atomic by a database transaction alone. The immutable package MUST be persisted and validated before its epoch is activated in the ledger; a partial import remains inactive; recovery re-validates the binding between ledger and package before use.

A written provisioning procedure (machine, media, residue handling, copy verification) is a Phase 5 deliverable and a precondition of the RESEARCH profile. A provisioning run that is interrupted discards the epoch; it is not resumed unless resumption is shown not to duplicate or reorder entropy. Do not publish hashes of secret vault contents as part of the public evidence package; even a public digest is a function of the secret and changes the ideal secrecy assumptions.

Vaults MUST be immutable in identity, never cloned into a second active sender, never backed up for active reuse, never imported over a previous epoch. An endpoint MUST reject role mismatch or incorrect sizes. Provisioning copies and temporary media must be handled as secrets; erasure limitations must be documented. Offline replenishment creates a new independent epoch, with no derivation from old secrets. Receivers may accept multiple locally authorized epochs; retiring an epoch is local and irreversible. No remote reset or slot-state negotiation.

Baseline storage may retain secrets on disk; it does not promise forward secrecy against later vault theft. Logical retirement is distinct from physical erasure (SSD wear leveling, WAL, backups, RAM and swap can retain material). No claim of secure deletion from SQLite. An optional later hardware design must independently address these remnants.

## 7. Durable state machine

SQLite tables (conceptual): epochs(epoch_id,role,N,profile,status); tx_slots(epoch,dir,index,state); outbox(packet_id,wire_bytes,local_status); rx_slots(epoch,dir,index,attempt_count,state); inbox(packet_id UNIQUE,plaintext,received_at); audit(event_id,event_type,public identifiers). Secret bytes reside in a restricted local vault, not in event logs. Use BEGIN IMMEDIATE for allocation and state updates, explicit commits, foreign keys, unique constraints, and a durable configuration fixed as a pair: either WAL journal mode with synchronous=FULL, or rollback-journal mode with synchronous=EXTRA. synchronous=FULL alone does not name a durable configuration. The endpoint MUST check both settings at startup and refuse to run otherwise. The database driver MUST be used with no implicit transaction statements; every BEGIN IMMEDIATE and COMMIT is explicit. The ledger MUST be on a local filesystem. Exactly one live process per ledger, enforced by an exclusive lock held for the life of the process. The ledger is bound to a random installation identifier stored outside the ledger directory and the endpoint refuses to start on mismatch; this catches a ledger moved to another installation, does not catch a copy made elsewhere on the same installation, and is an accident tripwire with no rollback-protection claim. Never restore an old DB automatically. Local timestamps are diagnostic only.

### 7.1 Sender

States FREE → BURNED → SEALED (terminal allocation states; SEALED permits retransmission of existing bytes only). BURNED without a committed outbox is an irrecoverable gap. Burn and seal are deliberately two transactions: the no-reuse property then depends only on the burn committing before any secret is read. A single transaction covering allocation, construction and outbox insert is not permitted, because a crash after construction and before commit would free the slot and allow a second construction under the same secrets, violating S1. Because allocation is "next unused slot", FREE and BURNED MAY be represented as one monotonic cursor per direction.

1. Validate plaintext locally before allocation.
2. In a durable transaction allocate the next unused slot for the local send direction; mark BURNED; commit. No secret use before commit succeeds.
3. Only the live allocating operation may use this slot exactly once to construct a packet. No recovery worker may reconstruct it from plaintext. If construction fails, abandon slot.
4. Insert exact wire bytes and set SEALED in one durable transaction. The transaction's precondition is that the slot is still BURNED and was burned by this process instance, identified by a random token chosen at process start; otherwise it aborts. Do not transmit before commit.
5. Transmit or retry only exact committed wire bytes. ACK status, if later implemented, is advisory and never changes key availability.

On restart, SEALED rows can be retransmitted. BURNED rows without outbox are abandoned. If commit result is uncertain, close connection and inspect durable state; never reuse or reconstruct an uncertain slot. An uncertain seal is reported to the caller as a distinct outcome ("may have been queued; check status before resending"), because if the seal did commit the message will be transmitted on the next retry pass, and a caller who blindly resends would send it twice in two slots. Multiple callers serialize allocation; no multiple active instances may share cloned state. An atomic outbox ensures ciphertext is durable before network exposure, not exactly-once network delivery.

### 7.2 Receiver

States OPEN → ACCEPTED, REJECTED_AUTHENTICATED_FORMAT, or LOCKED. OPEN contains a durable attempt counter. Terminal slots never verify again.

1. Reject incorrect wire length, magic/version/reserved bits, unknown epoch, wrong direction, out-of-range slot. No allocation of attacker-chosen arbitrary indices.
2. Serialize receiver processing per slot (single receiver worker in v1). If terminal, discard without consulting key. Otherwise reserve one attempt in a durable transaction and commit before verification. If counter already R, lock slot and reject.
3. Verify tag. On failure, keep slot OPEN if attempts remain; otherwise LOCKED. No plaintext output. No network-visible response of any kind.
4. On valid tag, decrypt and parse. In one durable transaction insert a uniquely identified inbox record and mark ACCEPTED, or mark REJECTED_AUTHENTICATED_FORMAT if parsing fails. No external action before commit.
5. If interrupted after attempt reservation but before acceptance, that attempt is lost; a later attempt may accept an identical packet if budget remains. The durable state cannot tell an interrupted final attempt from a failed one whose lock write was lost, so the recovery rule is stated on durable state: at recovery, with no live operation owning the slot, a slot whose attempt count equals R and which is not ACCEPTED or REJECTED_AUTHENTICATED_FORMAT becomes LOCKED. This rule applies at recovery only; during normal operation OPEN with count R is the legitimate state of the final permitted check while it runs.

Receiver-side attempt caps deliberately permit denial of service by exhausting known slot indices. Removing the cap requires a new security accounting model. Invalid tags MUST NOT immediately erase a slot unless the configured cap is reached. Inbox uniqueness gives at-most-once durable insertion; it does not give exactly-once UI notifications, external callbacks, or arbitrary application effects. Those consumers must be idempotent or transactional.

Lock events and failed-attempt counts MUST be surfaced to the local user, since with no acknowledgements the sender cannot learn that a slot was locked and may keep spending pad on it.

Inbox read contract: reads are idempotent and keyed by packet identifier; a separate "seen" marker is advisory. Presentation order within a direction is slot order. The receiver never synthesizes the content of a gap, never declares a gap permanent and never waits on one; a delayed valid packet may fill a gap later. No ordering between the two directions is provided.

### 7.3 Crash and rollback assumptions

Supported, tier 1 (fully tested): process kill at any instruction, restart, partial transactions, concurrent callers, disk full, I/O errors returned to the application, duplicate network sends. Supported, tier 2 (by assumption, with partial evidence): operating system crash and power loss on storage that honors flush requests, under the configuration fixed in section 7. Tier 2 evidence is a deterministic fault-injecting storage layer that discards or reorders unsynced writes, plus whole-VM hard-stop tests as partial integration evidence for one named stack. The failure these tests aim at is loss of a committed burn; loss of a seal alone abandons a slot but reuses nothing. Unsupported: storage that lies about fsync, adversarial disk modification, restoring an old matching DB and vault snapshot, cloning a live endpoint, full OS compromise. Fail closed on detectable inconsistency. A counter kept in the same rollbackable database is not anti-rollback protection. HARDENED profile may use independently trusted monotonic counters with a reviewed crash protocol, or permanently retire an epoch after uncertain recovery. A software-only design cannot reliably detect arbitrary whole-state rollback.

Consequences of rollback, stated so that the exclusion is not mistaken for harmlessness. At the sender: a slot is used twice, which reveals the XOR of the two plaintext frames, and two genuine tags under one key reveal 128 linear equations on the Toeplitz seed. At the receiver: attempt counters are reset, so the adversary gains fresh attempts and the numeric forgery bound no longer holds, and a replayed genuine packet is accepted again. The restored inbox still holds one row per packet, so the repeated acceptance is visible only to a record the rollback does not rewind. Rollback needs no attacker: restoring a backup, reverting a VM snapshot, copying a directory or a file-sync conflict each produce it.

## 8. Relay and availability

Relay accepts opaque fixed-length packets and exposes bounded queues per configured endpoint. It may provide transport receipt IDs, but these have no cryptographic authority. Client retries from committed outbox, with bounded retry policy and optional user-triggered resend. Once automatic retries stop, only a user-triggered resend can bring about the delivery that the conditional liveness property in section 9 takes as its premise. Each injected packet that passes the header checks costs the receiver one durable commit, and the relay has no access control; both are availability limits consistent with the threat model. Relay can drop all traffic forever; no unconditional liveness is asserted. Client UI distinguishes queued, submitted to relay and locally received; no claim of remote delivery absent an authenticated application receipt. Even authenticated receipt does not create common knowledge. No shared clock, remote slot cursor, or distributed consensus is required.

## 9. Formal model

TLA+ variables: txState, outbox, network multiset, rxAttempts, rxState, inbox, liveOperations, epochStatus, ghost history of original seal events, and ghost histories of acceptance events and of MAC checks. No rollback action rewinds a ghost history; they are verification instruments, not a proposed mechanism. Model cryptography abstractly as authentic packet predicate; mathematical forgery is separately bounded, not proved by TLC. Include adversary packet injection, mutation, duplication, dropping and reordering; crashes clear volatile operations; recovery preserves durable state. Model commit as atomic; explicitly state refinement assumptions. Also model: a commit whose outcome is unknown to the caller; epoch import and retirement, including retirement at the receiver while the sender is live; and the recovery-only lock rule of section 7.2. History properties, in addition to S1 to S9: at most one lifetime acceptance per packet; at most R lifetime MAC checks per slot; attempt counters never decrease.

Safety properties:
- S1: At most one original seal per (epoch,direction,slot) in ghost history, including seals never transmitted.
- S2: Every transmitted legitimate packet is an exact durable outbox value.
- S3: No burned slot becomes free; terminal state monotonicity.
- S4: Inbox implies verified authenticity in ideal-MAC abstraction; no duplicate inbox IDs.
- S5: Attempt counters monotonic and bounded by R; MAC check implies prior durable reservation.
- S6: Direction/epoch isolation and bounded valid indices.
- S7: Exhaustion prevents new seals; crash never grants new authority over burned slots.
- S8: No network event alters sender allocation eligibility.
- S9: No external application delivery before inbox commit (model durable insertion, not arbitrary callbacks).

Liveness: only conditional. Under fair scheduling, remaining attempts, non-retired epoch and eventual delivery of a valid packet without hostile exhaustion, it eventually reaches inbox. Do not assert liveness under permanent partition or exhausted capacity. Model small domains (2 directions, 2–3 slots, R=1–2, bounded network multiplicity). Report state counts, depth, configuration, TLC version and any bounds. Add explicit sender rollback as a negative-control model expected to violate S1. Add receiver rollback as a negative control expected to violate the history properties; the current-state invariants S4 and S5 are expected to keep passing, which is why the histories exist. Add cloned sender ledger, non-atomic allocation, single-transaction sender and lost committed burn as negative controls expected to violate S1. Two senders sharing one correctly serialized ledger are not a negative control. If a predeclared control does not fail, fix the control; do not weaken the model. In Phase 3 the implementation emits public state transitions and sampled traces are checked against the model's next-state relation; this is evidence, not a refinement proof. Add unsafe allocation-after-send and unsafe receiver deduplication mutations; confirm counterexamples. A finite model check is not a general proof of the code.

## 10. Implementation layout

```
entropy-ledger/
  README.md
  docs/SPECIFICATION.md
  docs/THREAT_MODEL.md
  docs/SECURITY_ARGUMENT.md
  docs/REVIEW_FINDINGS.md
  docs/SECOND_REVIEW.md
  docs/DECISION_LOG.md
  docs/IMPLEMENTATION_PLAN.md
  pyproject.toml
  src/entropy_ledger/
    framing.py       # strict canonical parser
    otp.py           # exact-length XOR
    authentication.py # reference Toeplitz MAC
    provisioning.py  # profile and manifest handling
    vault.py         # secret access by directional slot
    ledger.py        # transactions and state transitions
    protocol.py      # send/receive orchestration
    relay.py         # opaque transport
    cli.py
  formal/Protocol.tla
  formal/Protocol.cfg
  simulator/network.py
  simulator/crash.py
  tests/unit/
  tests/property/
  tests/adversarial/
  tests/recovery/
  experiments/
  evidence/
```

Proposed CLI (not implemented): `el provision --profile test --slots 4096 --output ./private`; `el init --package ./private/alice`; `el send --text 'hello'`; `el receive`; `el retry`; `el status`; `el simulate --seed 42 --scenario hostile-network`. Never accept secret key bytes on command lines or log plaintext by default. Exclude private vaults, DBs, plaintext traces and secrets from version control. Public tests use clearly labeled synthetic fixtures only.

## 11. Verification matrix

| ID | Scenario | Acceptance |
|---|---|---|
| C01 | Known vectors and independent reference | exact bytes match |
| C02 | Exhaustive tiny Toeplitz family | uniform difference and pairwise tags |
| C03 | Bit flips in header, ciphertext, tag | rejected for selected test vectors; do not infer universal zero forgery probability |
| C04 | wrong direction/epoch, malformed length, index overflow | safe rejection, bounded resources |
| C05 | same plaintext twice | distinct allocated slots; do not test ciphertext inequality as an invariant |
| N01 | drop all packets | no reuse, no false receipt |
| N02 | reorder, duplicate, delay | at most one durable inbox row per ID |
| N03 | malicious pre-injection and repeated attempts | bounded durable attempts, explicit lockout |
| N04 | replay old epoch and cross-direction packet | no wrong-epoch or wrong-direction acceptance |
| R01 | kill before/after burn commit | no exposed reuse |
| R02 | kill after seal before outbox commit | slot abandoned, never reconstructed |
| R03 | kill after outbox commit before/during send | identical bytes on retry |
| R04 | kill after receiver attempt commit | attempt consumed, no duplicate insertion |
| R05 | kill during/after inbox commit | correct recovery, unique inbox |
| R06 | concurrent send callers | unique slot allocation |
| R07 | disk full/IO errors | fail closed; no emission from uncommitted outbox |
| R08 | restore old matching vault and DB at the sender | negative control demonstrates slot reuse (baseline limitation) |
| R09 | exhausted reserve, epoch retirement | no new allocation |
| R10 | corrupt/inconsistent detectable ledger | refuse use, require new epoch |
| R11 | fault-injecting storage discards or reorders unsynced writes at each persistence boundary | no committed burn lost under the required configuration |
| R12 | R11 with synchronous commits disabled | negative control: a committed burn is lost. Under VM hard-stop a surviving control is inconclusive, not a pass |
| R13 | restore old DB at the receiver, replay genuine and forged packets | negative control: repeated lifetime acceptance and attempts beyond R, shown against a record outside the restored state |
| R14 | wrong journal mode or synchronous setting; second process; ledger moved to another installation | refuse to start |
| R15 | second connection attempts allocation while the first holds the write lock | blocked; no implicit transaction escapes |
| P01 | one bit flipped in P, in S, in B of one package | import refused in each case; with the integrity check bypassed, the P case is accepted with altered plaintext (negative control) |
| P02 | crash between package persistence and ledger activation; duplicate or retired epoch_id | epoch inactive; import refused |
| X01 | rejection classes: structurally invalid; bad tag; good tag with unparseable frame; verification interrupted after reservation | respectively: no durable effect; exactly one attempt consumed; slot terminal with no inbox row; reserved attempt stays consumed |

Use Hypothesis stateful tests with seeded traces and shrinking; simulator must log public IDs, fault events and results, not secrets. Test real subprocess kill at persistence boundaries, not just mocked exceptions. Run on Linux and Windows where filesystem guarantees can be documented. No assertion that empirical absence of forgeries proves the 128-bit bound.

## 12. Experiments and metrics

Predeclare scenarios: clean; 10/30/60/100% independent drop; burst loss; duplication; reorder; prolonged partition; targeted injection and slot exhaustion; crash at each instrumented boundary; concurrent allocation. Use fixed seed sets, independent holdout seeds, and negative controls. Suggested initial gate: 100 seeds × 1,000 actions per randomized scenario plus exhaustive small-state model checks and one real process-kill case per boundary/platform; revise only with documented rationale. Record attempted, burned, sealed, sent, received, accepted, rejected, locked and abandoned slots; unique deliveries; invariant violations; bytes of entropy provisioned/consumed per accepted payload byte; p50/p95 latency; throughput; DB durability overhead; test versions and hashes of public fixtures/results. Distinguish attempts from original seals and valid retransmissions.

Capacity: N=1,000,000 slots per direction requires 4,224,000,000 secret bytes per endpoint, approximately 4.224 GB decimal (both directions). Maximum application payload is 1,021,000,000 bytes per direction if every slot is filled and delivered. Minimum secret cost is 2112/1021 ≈ 2.07 bytes per useful byte at full utilization, excluding wasted slots and metadata. A 100-byte message burns 2,112 bytes. Wire cost is 1,072 bytes per packet excluding transport. Fixed framing hides exact within-frame length but not message count or timing. Padding and dummy traffic consume entropy and are optional future experiments.

## 13. Delivery gates

| Phase | Deliverables | Exit condition |
|---|---|---|
| 0 | Specification, threat model, security argument, decision log | independent review of construction, attack bound, assumptions and wire layout. Ruling 2026-12-01 (D-20): two AI reviews do not satisfy this. Phase 1 modelling and TEST-profile work may proceed, since they handle no secrets; review by a human cryptographer is required before any RESEARCH claim |
| 1 | Formal model and negative controls | bounded TLC checks pass; expected unsafe variants fail |
| 2 | Primitives, parser and provisioning | independent vectors; exhaustive tiny tests; no secret logs |
| 3 | Ledger, client and relay | two clients communicate with synthetic vault; durable invariants tested |
| 4 | Fault harness and experiments | preregistered test matrix passes; reproducible evidence and limitations |
| 5 | Demo and physical entropy feasibility | clear distinction between TEST and RESEARCH profiles; reviewed provisioning process |
| 6 (optional) | Hardware anti-rollback and erasure research | separate threat model and evidence; no inherited guarantees without validation |

No real sensitive traffic during phases 0–5. A failed security invariant blocks advancement. Record failures, not just successful runs. Require review before changing wire format, authentication algorithm, attempt caps or threat assumptions.

## 14. Research questions and design decisions

Q1: Can irreversible local allocation eliminate coordination-dependent secrecy failures? Q2: How much entropy is lost under adversarial delivery and crashes? Q3: Which guarantees require trusted persistence rather than protocol changes? Q4: Can a smaller polynomial universal hash reduce key cost without making the proof or implementation overly fragile? Q5: How can physical provisioning and replenishment be made practical without hidden computational assumptions?

Decisions made for this draft: two endpoints only; fixed 1 KiB frames; exact Toeplitz authentication rather than compact polynomial MAC; eight attempts per slot (provisional, to be measured against 256); one receiver worker; SQLite and Python; explicit omission of ACKs in v1; no active-vault backup/restore; no hardware in baseline. These are proposed engineering defaults. The owner's rulings of 2026-12-01 on the questions raised in review are recorded in DECISION_LOG.md; defaults not ruled on there remain proposals. They are intentionally conservative for verification and can be changed by documented review.

## 15. Primary literature and review anchors

- C. E. Shannon, Communication Theory of Secrecy Systems (1949), https://www.cs.virginia.edu/~evans/greatworks/shannon1949.pdf: perfect secrecy and key entropy.
- M. N. Wegman and J. L. Carter, New hash functions and their use in authentication and set equality (1981), DOI 10.1016/0022-0000(81)90033-7: universal hashing and information-theoretic authentication.
- M. J. Fischer, N. A. Lynch and M. S. Paterson, Impossibility of Distributed Consensus with One Faulty Process (1985), DOI 10.1145/3149.214121: limits of deterministic asynchronous consensus; not a claim that this protocol implements consensus.

The Fischer, Lynch and Paterson result assumes reliable message delivery. It is kept as context, but it is not the result behind this document's statements about unreliable channels and common knowledge; those rest on the following.

- E. A. Akkoyunlu, K. Ekanadham and R. V. Huber, Some constraints and tradeoffs in the design of network communications (SOSP 1975), DOI 10.1145/800213.806523, and J. Gray, Notes on Data Base Operating Systems (LNCS 60, 1978), DOI 10.1007/3-540-08755-9_9: the two generals problem.
- J. Y. Halpern and Y. Moses, Knowledge and common knowledge in a distributed environment (JACM 37(3), 1990), DOI 10.1145/79147.79161: common knowledge is not gained over unreliable communication.
- H. Krawczyk, LFSR-based Hashing and Authentication (CRYPTO 1994, LNCS 839, 129-139): Toeplitz hashing with a fully random matrix, which is the construction of section 5. The LFSR-generated variant in the same paper is not used here.
- D. J. Bernstein, Stronger security bounds for Wegman-Carter-Shoup authenticators (EUROCRYPT 2005, LNCS 3494, 164-180), and C. Portmann, Key recycling in authentication (IEEE Trans. Inf. Theory 60(7), 2014), arXiv:1202.1229: multi-attempt bounds and the recycled-key variant left as open research (DECISION_LOG D-03).
- NIST SP 800-90B (2018), and the leftover hash lemma (Impagliazzo, Levin and Luby, STOC 1989, DOI 10.1145/73007.73009): entropy source practice and information-theoretic extraction, for the RESEARCH requirements in section 2.
- SQLite documentation on PRAGMA synchronous and on atomic commit testing, sqlite.org: the durable configuration in section 7 and the fault-injection method in section 7.3.

Which of these were read in the source and which were confirmed at the bibliographic level only is recorded in REVIEW_FINDINGS.md section 5.

The specific wire format, state machine, Toeplitz instantiation and security argument above are proposed for this POC, not extracted from a standardized protocol. They have been reviewed twice by AI reviewers and by no human cryptographer; they have not been formally checked or executed. Review must cover adaptive verification, receiver side effects, persistence refinement and entropy assumptions before security claims are promoted.

## 16. Changes from v0.1

v0.1 is commit de5a170. Amendment and finding numbers refer to REVIEW_FINDINGS.md; decisions to DECISION_LOG.md. The owner ruled on the open decisions on 2026-12-01.

| Amendment | Sections changed | Disposition in v0.2 |
|---|---|---|
| AM-01 | 2 | Applied: preconditions for the RESEARCH profile (D-15) |
| AM-02 | 2, 5.2, 7.2 | Applied: timing split; constant-time comparison is MUST; no receiver response (D-13) |
| AM-03 | 7, 7.3, 11 | Applied: two crash tiers, durable configuration as a pair, startup check, rows R11, R12, R14, R15 (D-14) |
| AM-04 | 7, 7.3, 9, 11 | Applied: rollback consequences, exclusive lock, installation binding, local filesystem, row R13 |
| AM-05 | 5.3, 7.2, 14 | Applied: R=8 marked provisional; lock events surfaced locally (D-05) |
| AM-06 | 7, 7.1 | Applied: one live process, seal precondition with owner token, uncertain-seal outcome |
| AM-07 | 4 | Applied: epoch_id source and uniqueness, tombstones |
| AM-08 | 5.3 | Not applied: held until the Claim 8 proof is reviewed (D-21). A pointer was added |
| AM-09 | 4, 5.4 | Applied: UTF-8 rule, shared validator, boundary vectors; type 2 removed (D-16) |
| AM-10 | none | Not applied: optional and not ruled on |
| AM-11 | 15 | Applied as additions: the v0.1 entries are kept and the Fischer-Lynch-Paterson entry is qualified |
| AM-12 | 9 | Applied: extra model actions, ghost histories, history properties, negative controls, trace checking |
| AM-13 | 5.3, 6, 11 | Applied: identical-copies assumption, integrity check, activation order, provisioning procedure, rows P01, P02 |
| AM-14 | 5.3 | Applied in the form ruled under D-07: accounting domain, Q and delta stated with every bound; no fixed ceiling |
| AM-15 | 4, 5.4 | Applied: magic and version, exact length, mid-size vector |
| AM-16 | 7.2, 8 | Applied: recovery-only lock rule; liveness premise |
| AM-17 | 7.2 | Applied: inbox read contract and ordering |
| AM-18 | 7 | Applied: burn-first rationale; cursor permitted, not required |

Also changed: section 10 lists the documents under docs/ (D-18); section 11 gains row X01 for the four rejection classes; section 13 records the Phase 0 gate ruling (D-20).

Nothing in v0.2 removes or weakens a v0.1 requirement except the removal of frame type 2, which had no defined consumer. No new security guarantee is claimed. v0.2 has not been reviewed by anyone other than its drafter.
