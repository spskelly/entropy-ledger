# Entropy Ledger: Threat Model

**Applies to:** SPECIFICATION.md v0.1-draft (review basis; v0.2-draft applies the accepted amendments) | **Status:** Phase 0 review draft | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md (status text aligned with v0.2; goals G2 and G3 restated over the bad event F; seed-mismatch wording)

This expands section 2 of the specification into something that can be tested against. It is a supporting document: SPECIFICATION.md is the normative text, and on any conflict the specification governs (proposed rule, DECISION_LOG D-25). Where the specification is silent or inconsistent, this document states the gap and points to the finding in REVIEW_FINDINGS.md or THIRD_REVIEW.md rather than choosing silently. It was written against v0.1; sections 3.2 and 6 record proposals that v0.2 has since adopted, and are kept as the reasoning behind them.

## 1. Assets

| ID | Asset | Property wanted | Where it lives |
|---|---|---|---|
| AS1 | Message plaintext | Confidentiality, integrity | Sender memory, receiver inbox table |
| AS2 | Pad P per slot | Confidentiality; used at most once | Both vault files; provisioner while it exists |
| AS3 | Authentication secrets s, B per slot | Confidentiality; one genuine tag per slot | Same as AS2 |
| AS4 | Sender allocation state | Integrity, durability, monotonicity | Sender ledger DB |
| AS5 | Receiver attempt counters and slot states | Integrity, durability, monotonicity | Receiver ledger DB |
| AS6 | Outbox wire bytes | Integrity (exact bytes), durability | Sender ledger DB |
| AS7 | Inbox records | Integrity, at-most-once insertion | Receiver ledger DB |
| AS8 | Vault capacity (unused slots) | Availability | Both endpoints |

AS4 and AS5 are unusual: in most applications losing the last committed transaction is a data-loss annoyance. Here, losing a committed burn (AS4) can lead to pad reuse, and losing a committed attempt (AS5) hands the adversary extra forgery attempts. Durability is a security property in this design.

## 2. Parties and trust

| Party | Trusted for | Not trusted for |
|---|---|---|
| Endpoint A, endpoint B (process, OS, local disk) | Everything | Nothing is withheld from them. A compromised endpoint ends all guarantees. |
| Provisioner (machine, operator, media) | Generating, copying and delivering vaults; leaving no residue | It sees every secret of the epoch. It is the single most valuable target and the spec says least about it (F-13). |
| Entropy source | Producing bits that satisfy assumption A1 | Cannot be validated by testing alone (F-01) |
| Relay | Nothing | May read, store, drop, delay, reorder, duplicate, modify and inject |
| Network | Nothing | Same as relay |
| The other endpoint | Honest behavior | Either endpoint can forge messages "from" the other; there is no non-repudiation |

## 3. Adversary

### 3.1 In scope (baseline, all profiles)

- Unbounded computation and unbounded storage, for unbounded time.
- Full control of the relay and network: read, record, drop, delay, reorder, duplicate, modify, inject, for any packet in either direction.
- Knowledge of the specification, the code, all public identifiers (epoch IDs, roles, slot counts), and all headers.
- Injection of packets aimed at any slot index, including slots the sender has not used yet.
- Influence over plaintexts (chosen or known plaintext), including adaptively.
- Observation of whether an injected packet was accepted, to the extent endpoint behavior reveals it.
- Unlimited attempts, limited only by what the receiver's durable counters enforce.

### 3.2 Timing: decided 2026-12-01 (D-13), as proposed below; now in spec v0.2 section 2

The specification says the adversary may "observe timing" and in the same paragraph places "side channels" outside the model. These cannot both be taken at face value, because the forgery bound assumes the adversary learns only accept or reject (SECURITY_ARGUMENT Claim 5), and a Python implementation gives no control over secret-dependent timing.

Proposed resolution (amendment AM-02): split timing in two.

- **In scope:** network-visible timing of packet transmission (when the sender sends, when a reply appears). This is traffic analysis and the design does not hide it.
- **Out of scope for TEST and RESEARCH, stated as an unmitigated limitation:** fine-grained timing of verification and decryption at the receiver as observed by a remote party. The receiver gives no network response to any received packet (a MUST NOT in spec v0.2 section 2; this sentence said SHOULD until 2026-12-04, when it was aligned with the specification). That removes the direct channel, but a co-located or relay-positioned observer who can correlate arrival with later behavior is not addressed.

### 3.3 Out of scope (excluded, not mitigated)

Each exclusion lists what happens if it occurs, because excluding a threat does not make it harmless.

| Excluded threat | Consequence if it happens | Detectable in software? |
|---|---|---|
| Endpoint compromise (malware, malicious OS, physical access while unlocked) | Total loss | No |
| Theft of a vault file at rest, at any later time | All recorded traffic for that epoch, past and future, is readable; all tags forgeable | No. Used pads are retained (F-15) |
| Compromise of provisioner, media or delivery | Total loss for the epoch | No |
| Entropy source defect or compromise | Bounds degrade by an unknown delta, possibly to nothing | Partly: gross defects only |
| Sender state rollback or clone (backup restore, VM snapshot revert, copied directory, file sync) | Pad reuse: XOR of two plaintext frames disclosed; tag key partially disclosed | Not at the sender. Possibly at the receiver (AM-10) |
| Receiver state rollback or clone | Attempt counters reset, so the forgery bound no longer holds; replayed genuine packets are accepted again. The restored inbox still shows one row per packet, so the repeat is visible only to a record the rollback does not rewind | No |
| Accidental corruption of one vault copy, at provisioning or later | In the pad: the packet still authenticates and different plaintext is accepted. In the mask alone: the genuine packet always fails authentication. In the seed, or in both: it usually fails, but a flip of the unused last bit of S changes nothing, other seed differences leave some tags unchanged, and seed and mask differences can cancel for a particular packet, so such a mismatch can go unnoticed | At import, by a private integrity check over the whole package (AM-13). After import: excluded from the baseline model (spec v0.2 section 6) unless a later revision adds a check on read |
| Storage that acknowledges fsync without persisting; power loss on such storage | Same as rollback of the last transactions | No |
| Adversarial modification of the ledger or vault files | Arbitrary | Only gross corruption |
| Power, EM, cache or memory side channels | Leakage of P, s, B | No |

Rollback deserves emphasis. It is listed as out of scope, yet for a hobbyist or research deployment it is, in this reviewer's judgment and without measurement, the most likely way the central property (no slot reuse) fails, and it happens through ordinary well-meant actions: restoring a backup, reverting a VM snapshot, copying a project folder to another machine, or a sync tool resolving a conflict. See F-04.

## 4. Security goals

| ID | Goal | Holds against | Depends on |
|---|---|---|---|
| G1 | Message contents are perfectly secret from a passive adversary | Section 3.1 adversary who does not inject | A1, A2, A3, A6 |
| G2 | Message contents are secret from an active adversary up to statistical error Q / 2^128 + 2 delta. Provisional and not adopted by the specification: rests on SECURITY_ARGUMENT Claim 8, whose proof was rewritten on 2026-12-04 and is unreviewed (D-21). Nothing is claimed about secrecy after F | Section 3.1 | A1 to A8 |
| G2a | A packet the peer did send is accepted with the plaintext the peer sent | Honest endpoints | A8 (identical vault copies) |
| G3 | The probability of the bad event F is at most Q / 2^128 + delta. F: the receiver's tag check passes on a packet that is not the genuine packet for its slot, whether that packet then reaches the inbox or is rejected for format. In particular no forged packet reaches the inbox except with that probability. F, genuine packet and Q are defined in SECURITY_ARGUMENT section 1.1 | Section 3.1 | A1, A2, A3, A4, A7, A8 |
| G4 | No pad or tag key is used for two different packets | Supported crash set (section 6) | Durable ledger |
| G5 | Each accepted packet is inserted into the durable inbox at most once | Supported crash set | Durable ledger |
| G6 | Network events never change which slots the sender may use | Always | Design (no network input to allocation) |
| G7 | On exhaustion, detected inconsistency or unsupported recovery, the endpoint stops rather than continues | Supported crash set | Implementation |

Assumption IDs refer to SECURITY_ARGUMENT.md section 2.

Explicit non-goals, restated because each is something a user might assume: delivery, delivery confirmation, ordering across directions, exactly-once application effects, anonymity, metadata privacy, forward secrecy, post-compromise security, non-repudiation, availability under injection, and any guarantee after rollback.

## 5. Attack surface by trust boundary

| Boundary | Input an adversary controls | Main risks | Spec reference |
|---|---|---|---|
| Network to receiver | Arbitrary bytes of any length | Parser confusion; attempt exhaustion (F-05); forced disk syncs (F-17); forgery | 4, 7.2 |
| Receiver to application | Decrypted frame content after authentication | Format oracle after a successful forgery; duplicate or unordered presentation (F-16) | 7.2 |
| Application to sender | Plaintext, call concurrency, call timing | Concurrent allocation races (F-06); schedule leaks content | 7.1 |
| Sender to network | None (output only) | Emitting bytes that are not the committed outbox bytes | 7.1 |
| Process to disk | None in baseline; crash timing | Lost or torn commits; uncertain commit outcome (F-03, F-06) | 7, 7.3 |
| Provisioner to endpoints | None in baseline | Mismatched copies; residue; role confusion; epoch ID collision (F-07, F-13) | 6 |
| Operator to endpoint | Backups, copies, snapshots, CLI arguments | Rollback and cloning (F-04) | 7.3 |
| Client to relay | None trusted | Queue flooding, queue draining by third parties (F-17) | 8 |

## 6. Crash model: decided 2026-12-01 (D-14), as proposed below; now in spec v0.2 section 7.3

The specification supports "process kill, restart, partial transactions, interrupted writes under the documented database/filesystem durability model". It does not say whether sudden power loss or OS crash is supported.

This matters because the two cases exercise different things. After a process kill, the operating system still holds every write the process made and will flush it; the application's fsync calls are irrelevant. Only an OS crash or power loss tests whether committed transactions are really on stable storage. The verification matrix (R01 to R07) contains only process-kill and I/O-error cases, so as written it cannot tell a correctly configured database from one running with synchronous writes disabled (F-03).

Proposed resolution (amendment AM-03), two tiers:

- **Tier 1, supported and tested in Phases 3 and 4:** process kill at any instruction; concurrent callers; disk full; I/O errors returned to the application.
- **Tier 2, supported by assumption and tested as far as practical in Phase 4:** OS crash and power loss on storage that honors flush requests. Evidence, in two kinds. First, a deterministic fault-injecting storage layer under SQLite that discards or reorders unsynced writes; under it, a negative control with synchronous writes disabled must lose a burn commit. Second, whole-VM hard-stop tests on a named hypervisor and storage configuration, as partial integration evidence only: a hard stop of the guest does not necessarily destroy data the host has already accepted, so a negative control that survives there is inconclusive. Each test records which volatile layers it destroys. Storage that does not honor flushes remains excluded.

The failure to aim at is loss of the burn commit. Losing only the later seal commit leaves the slot burned and abandoned, which costs a message but does not reuse a pad.

## 7. Assurance profiles

The three profiles in the specification are kept. Review notes:

- **TEST**: no change. All Phases 1 to 4 work happens here.
- **RESEARCH**: the allowed claim, "conditional information-theoretic argument under model", is only meaningful once the conditioning step is specified and is itself information-theoretic. Until then RESEARCH has no defined entropy procedure and cannot be entered (F-01).
- **HARDENED**: future; unchanged.

No profile currently claims resistance to remote timing observation, rollback, or vault theft.

## 8. Assumption register

Status values: *by design* (follows from the protocol), *testable* (evidence can be produced in a later phase), *assumed* (cannot be established within this project).

| Assumption | Status | Evidence planned |
|---|---|---|
| A1 uniform independent vault | Assumed | Source model plus extractor proof for RESEARCH; none for TEST |
| A2 no leakage beyond wire and accept/reject | Assumed | None; documented limitation |
| A3 one packet per slot | Testable under crash tiers; assumed under rollback | TLA+ S1, recovery tests R01 to R07, negative control R08. In-process double construction is not yet covered by any requirement (THIRD_REVIEW TR-06, D-22) |
| A4 durable attempt cap | Testable under crash tiers; assumed under rollback | TLA+ S5, R04, new receiver-rollback negative control over ghost histories that rollback does not rewind |
| A8 identical vault copies | Testable at import; assumed afterwards (corruption after import is excluded, spec v0.2 section 6) | Private whole-package integrity check on both copies; pad-only corruption test |
| A5 honest endpoints and clean provisioning | Assumed | Provisioning procedure document (Phase 5) |
| A6 schedule independent of plaintext | Assumed; application responsibility | None |
| A7 one-bit verification feedback | Testable in part | Constant-time comparison API; no receiver network response; documented residual |
| Storage honors flush | Assumed | Fault-injection tests cover the software's use of flushes; VM hard-stop tests give partial evidence for one stack; neither covers a physical disk |
| Single live instance per ledger | Testable for one ledger path; a second copy on the same installation is not caught by the proposed tripwires | Exclusive lock test; clone negative control |
| Local, non-network filesystem | Testable at startup in part | Documented requirement |
