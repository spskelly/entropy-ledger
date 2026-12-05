# Entropy Ledger: Threat Model

**Applies to:** SPECIFICATION.md v0.3-draft | **Status:** Phase 0 review draft | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md; 2026-12-05 after FOURTH_REVIEW.md (aligned with v0.3-draft: D-22 to D-28, AM-19 to AM-43)

This expands section 2 of the specification into something that can be tested against. It is a supporting document: `SPECIFICATION.md` at its current version is the sole normative text, and on any conflict the specification governs (`DECISION_LOG.md` D-25). Historical gaps and review rationale are recorded in `REVIEW_FINDINGS.md`, `SECOND_REVIEW.md`, `THIRD_REVIEW.md`, and `FOURTH_REVIEW.md`.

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

### 3.2 Timing: decided 2026-12-01 (D-13); refined in spec v0.3 sections 2 and 8

The specification splits timing into two distinct surfaces:

- **In scope:** network-visible timing of packet transmission (when the sender sends, when a reply appears). This is traffic analysis and the design does not hide it.
- **Out of scope for TEST and RESEARCH, stated as an unmitigated limitation:** fine-grained timing of verification and decryption at the receiver as observed by a remote party. In spec v0.3 sections 2 and 8, the receiver MUST NOT send any network-visible response whose existence, content, or timing depends on the result of processing a received packet, and client relay fetch/dequeue/ack operations MUST be unconditional (independent of validation or MAC outcomes, AM-35). That removes direct network channels, but a co-located or relay-positioned observer who can correlate arrival with later behavior is not addressed.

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
| Accidental corruption of one vault copy, at provisioning or later | In the pad: the packet still authenticates and different plaintext is accepted. In the mask alone: the genuine packet always fails authentication. In the seed, or in both: it usually fails, but a flip of the unused last bit of S changes nothing, other seed differences leave some tags unchanged, and seed and mask differences can cancel for a particular packet, so such a mismatch can go unnoticed | At import, by a private integrity check over the whole package (AM-13). After import: excluded from the baseline model (spec v0.3 section 6) unless a later revision adds a check on read |
| Storage that acknowledges fsync without persisting; power loss on such storage | Same as rollback of the last transactions | No |
| Adversarial modification of the ledger or vault files | Arbitrary | Only gross corruption |
| Power, EM, cache or memory side channels | Leakage of P, s, B | No |

Rollback deserves emphasis. It is listed as out of scope, yet for a hobbyist or research deployment it is, in this reviewer's judgment and without measurement, the most likely way the central property (no slot reuse) fails, and it happens through ordinary well-meant actions: restoring a backup, reverting a VM snapshot, copying a project folder to another machine, or a sync tool resolving a conflict. See F-04.

## 4. Security goals

| ID | Goal | Holds against | Depends on |
|---|---|---|---|
| G1 | Message contents are perfectly secret from a passive adversary | Section 3.1 adversary who does not inject | A1, A2, A3, A5, A6 |
| G2 | Message contents are secret from an active adversary up to statistical error `min(1, Q / 2^128 + 2 delta)`. Provisional and not adopted by the specification: rests on `SECURITY_ARGUMENT.md` Claim 8 (rewritten 2026-12-04, audited and tightened by AI review 2026-12-05, awaiting human cryptographic review under D-21). Nothing is claimed about secrecy after F | Section 3.1 | A1 to A8 |
| G2a | A packet the peer did send is accepted with the plaintext the peer sent | Honest endpoints | A5, A8 (identical vault copies) |
| G3 | The probability of the bad event F is at most `Q / 2^128 + delta`. F: the receiver's tag check passes on a packet that is not the genuine packet for its slot, whether that packet then reaches the inbox or is rejected for format. In particular no forged packet reaches the inbox except with that probability. F, genuine packet and Q are defined in `SPECIFICATION.md` 5.3 and `SECURITY_ARGUMENT.md` 1.1 | Section 3.1 | A1, A2, A3 (incl. S2), A4, A5, A6 (secret-independence), A7, A8 |
| G4 | No pad or tag key is used for two different packets | Supported crash set (section 6) | Durable ledger |
| G5 | Each accepted packet is inserted into the durable inbox at most once | Supported crash set | Durable ledger |
| G6 | Network events never change which slots the sender may use | Always | Design (no network input to allocation) |
| G7 | On exhaustion, detected inconsistency or unsupported recovery, the endpoint stops rather than continues | Supported crash set | Implementation |

Assumption IDs refer to SECURITY_ARGUMENT.md section 2.

Explicit non-goals, restated because each is something a user might assume: delivery, delivery confirmation, ordering across directions, exactly-once application effects, anonymity, metadata privacy, forward secrecy, post-compromise security, non-repudiation, availability under injection, and any guarantee after rollback.

## 5. Attack surface by trust boundary

| Boundary | Input an adversary controls | Main risks | Spec reference |
|---|---|---|---|
| Network to receiver | Arbitrary bytes of any length | Parser confusion; attempt exhaustion (F-05); forced disk syncs (F-17); `audit` table disk exhaustion on discarded packets (AM-40, R23); forgery | 4, 7.2 |
| Receiver to application | Decrypted frame content after authentication | Format oracle after a successful forgery; unsurfaced `REJECTED_AUTHENTICATED_FORMAT` anomaly (D-28); duplicate or unordered presentation across epochs/directions (F-16, D-27) | 7.2 |
| Application to sender | Plaintext, call concurrency, call timing | In-process concurrent allocation races (F-06, R06); double construction (D-22); schedule leaks content | 7.1 |
| Sender to network | None (output only) | Emitting bytes that are not committed outbox bytes (S2); post-retirement outbox dispatch (D-24) | 7.1, 6 |
| Process to disk | None in baseline; crash timing | Lost or torn commits at sender, receiver, retirement, or package `fsync` boundaries; uncertain commit outcome; per-connection pragma drift (F-03, TR-03, D-23, AM-38, AM-39) | 6, 7, 7.3 |
| Provisioner to endpoints | None in baseline | Mismatched copies; residue; role swap / same-role package delivered to both endpoints (D-26); `epoch_id` collision (F-07, F-13); secret-derived binding digest leaked to logs (AM-38) | 6 |
| Operator to endpoint | Backups, copies, snapshots, CLI arguments | Rollback and cloning (F-04); accidental wrong-role import (D-26) | 6, 7.3 |
| Client to relay | None trusted | Queue flooding, queue draining by third parties (F-17); processing-dependent dequeue/ack leaking MAC outcomes (AM-35, N05) | 8 |

## 6. Crash model: decided 2026-12-01 (D-14), expanded in spec v0.3 section 7.3 (AM-21, AM-38)

After a process kill, the operating system still holds every write the process made and will flush it; the application's `fsync` calls are irrelevant. Only an OS crash or power loss tests whether committed transactions and persisted vault files are really on stable storage.

Two tiers (spec v0.3 section 7.3):

- **Tier 1, required to be tested at each instrumented persistence boundary in Phases 3 and 4:** process kill, restart, concurrent in-process callers, disk full, I/O errors returned to the application (kill at arbitrary non-boundary instructions supported by argument).
- **Tier 2, supported by assumption and tested as far as practical in Phase 4:** OS crash and power loss on storage that honors flush requests. Evidence, in two kinds. First, a deterministic fault-injecting storage layer under SQLite and the vault file layer that discards or reorders unsynced writes; under it, negative controls with synchronous writes or `fsync` disabled must lose commits/files. Second, whole-VM hard-stop tests on a named hypervisor and storage configuration, as partial integration evidence only: a hard stop of the guest does not necessarily destroy data the host has already accepted, so a negative control that survives there is inconclusive. Each test records which volatile layers it destroys. Storage that does not honor flushes remains excluded.

Tier 2 tests cover all five security-relevant persistence boundaries: (1) sender burn commit (R11, R12); (2) receiver attempt reservation commit (R16, R19); (3) receiver inbox-and-terminal commit (R17, R19); (4) epoch retirement and tombstone commit (R18); and (5) vault package `fsync(file)` + atomic `rename` + `fsync(dir)` prior to SQLite `ACTIVE` commit (P03).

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
| A3 one packet per slot (and S2 emit-after-commit) | Testable under crash tiers; assumed under rollback | TLA+ S1 and S2, recovery tests R01 to R07, R11/R12, R20 (one-shot construction authority + `op_id`), negative control R08 |
| A4 durable attempt cap | Testable under crash tiers; assumed under rollback | TLA+ S5a/S5b/S5c and H2, R04, Tier-2 receiver tests R16–R19, receiver-rollback negative control R13 over unrewound histories |
| A8 identical vault copies | Testable at import; assumed afterwards (corruption after import is excluded, spec v0.3 section 6) | Private whole-package integrity check on both copies; frame-preserving pad-only corruption control P01; role-binding test P02; package durability P03 |
| A5 honest endpoints and clean provisioning | Assumed | Provisioning procedure document (Phase 5) |
| A6 schedule, crashes and visible behavior independent of plaintext | Assumed; application and storage responsibility | None; variable-length `inbox` storage exhaustion (`SQLITE_FULL`) documented as a known caveat (FOURTH_REVIEW FR-02) |
| A7 one-bit verification feedback | Testable in part | `hmac.compare_digest`; no processing-dependent receiver response; unconditional relay dequeue/ack (N05); documented residual |
| Storage honors flush | Assumed | Fault-injection tests cover software use of flushes at all five boundaries (R11, R16–R18, P03); VM hard-stop gives partial evidence for one stack; neither covers a physical disk |
| Single live instance and single write connection | Testable for one ledger path; a same-installation copy is not caught by `install_id` | OS-level exclusive lock independent of SQLite connection (R14); single validating write factory checking `journal_mode`, `synchronous`, and `foreign_keys` (R21); clone negative control |
| Local, non-network filesystem | Testable at startup in part | Documented requirement |
