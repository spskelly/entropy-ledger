# Entropy Ledger
## Protocol and research implementation specification
**Version:** 0.3-draft | **Status:** Proposed, not audited or implemented. Revised after four AI reviews; no human cryptographic review yet | **Date:** 2026-12-05

Changes from v0.1 are listed in section 16; changes from v0.2 are listed in section 17. Supporting documents: `THREAT_MODEL.md`, `SECURITY_ARGUMENT.md`, `DECISION_LOG.md`, `IMPLEMENTATION_PLAN.md`, and historical review records (`REVIEW_FINDINGS.md`, `SECOND_REVIEW.md`, `SECOND_REVIEW_FOLLOWUP.md`, `THIRD_REVIEW.md`, `FOURTH_REVIEW.md`).

## 1. Purpose and scope

Demonstrate pairwise asynchronous messaging whose content confidentiality and bounded authentication security do not rely on computational hardness, and whose key-use safety does not require agreement about remote delivery. The research contribution is the integration of established cryptographic primitives with crash-safe local state, adversarial transport, and reproducible verification, not a new cipher or a solution to the Two Generals impossibility theorem.

Normative terms MUST, MUST NOT, SHOULD and MAY indicate implementation requirements. `SPECIFICATION.md` at its current version is the sole normative document (DECISION_LOG D-25). Supporting documents explain, justify, plan, or record review history and carry no independent normative force; on any conflict `SPECIFICATION.md` governs and the supporting document MUST be corrected to match. This specification is for a research POC only. Production use is out of scope until independent cryptographic review, implementation review, entropy validation and storage assurance have been completed.

### 1.1 Success criteria
- Two independently running clients exchange authenticated text over an untrusted relay after offline provisioning.
- No original encryption or authentication construction operation repeats a slot, including after supported crashes and concurrent in-process requests.
- Loss, duplication, reordering, corruption, delay and partition cannot induce key reuse or unauthenticated acceptance (except the stated mathematical forgery bound).
- A valid packet can be accepted out of order within a locally active finite vault and inserted into the durable inbox at most once.
- Exhaustion, inconsistent state and unsupported recovery fail closed.
- Formal model, executable tests, negative controls and experiment outputs are reproducible from a tagged revision.

### 1.2 Non-goals
Global identity discovery, public signatures, anonymous routing, multi-device synchronization, group messaging, infinite key replenishment, guaranteed delivery, guaranteed mutual knowledge, exactly-once external effects, protection from a fully compromised endpoint, undetectable whole-device rollback in software-only mode, and certified secure erasure. No blockchain, PKI, KDF, PRNG expansion or online agreement is required by the core protocol.

## 2. Threat model and assurance profiles

The adversary may record all traffic indefinitely, have unbounded computational power, control the relay, inject arbitrary packets, selectively drop/delay/reorder/duplicate packets, and observe the network-visible timing of packet transmission, sizes, headers and any exposed verification outcomes. The adversary does not initially know the vault secrets or control the trusted endpoint processes, provisioning environment or persistence mechanism. Physical compromise, malicious OS, side channels, entropy-source compromise and full-state rollback are outside the baseline model. Do not equate those exclusions with mitigations.

Timing is split in two. The network schedule (when packets are sent and when replies appear) is in scope and is not hidden. The fine-grained timing of tag verification and decryption at the receiver is one of the excluded side channels: the reference implementation is Python and cannot control it. This is an unmitigated limitation, not a mitigation, and the forgery bound in section 5.3 is conditional on the adversary learning at most one bit per verification attempt (whether the tag check passed). The receiver MUST NOT send any network-visible response whose existence, content, or timing depends on the result of processing a received packet (transport-layer framing, unconditional relay polling/dequeue as required in section 8, and independent application messages are distinct from processing-dependent responses); this removes one channel and proves nothing about the others.

| Profile | Entropy | Persistence | Allowed claim |
|---|---|---|---|
| TEST | Deterministic fixture or OS CSPRNG | Ordinary test DB | Functional behavior only |
| RESEARCH | Physical entropy with a documented source model and an information-theoretic extractor (requirements below) | Single trusted local DB, durable transactions | Conditional information-theoretic argument under model |
| HARDENED (future) | Validated physical source | Independent anti-rollback mechanism and reviewed key custody | Additional claims only after verification |

A hardware random number generator is not automatically a proof of uniformity or independence. Statistical tests can reject some defects but cannot establish perfect entropy. Let `delta` be the statistical distance between the joint distribution of (all vault secrets in the accounting domain, the adversary's side information about them) and (uniform independent secrets, the same side information, with the secrets independent of it). Any ideal-world event bound worsens by at most `delta` (added once per experiment, not per slot or per attempt). No computational expander may silently substitute for fresh randomness in RESEARCH mode.

The RESEARCH profile MUST NOT be entered, and no RESEARCH claim made, until a reviewed provisioning document specifies: the physical source; a lower bound on its min-entropy with the physical justification for it; the adversary's assumed side information about the source; an information-theoretic extractor with its theorem and proved error; where the extractor seed comes from and why it is jointly independent of all raw source blocks and the adversary's side information; and the resulting `delta` for the joint distribution of all vault material in the accounting domain together with the adversary's side information. If `delta` is computed as a sum across vaults or extracted blocks, the provisioning document MUST state and justify the exact composition conditions (independent vaults with independent seeds, or a block-source conditional min-entropy bound per block given all earlier blocks and side information with a strong extractor and a jointly independent seed, plus any seed-imperfection error added once per independent seed). Uniformity MUST NOT be justified by computational indistinguishability, by a random-oracle heuristic, or by a conditioner's name or certification alone. Hashing as such is not forbidden: a seeded universal hash used as an extractor satisfies this requirement when its theorem's conditions are met. Passing statistical test suites is a rejection filter only and contributes nothing to `delta`. The conditional mathematics of section 5.3 and all TEST-profile work do not depend on this document existing.

## 3. Architecture and trust boundaries

Offline provisioner creates matched copies of a pairwise vault. Each vault contains two disjoint directional reserves (A→B and B→A). Each direction has exactly one sending authority and one receiver. Each endpoint stores its own durable ledger, outbox and inbox. The relay stores opaque packets and is not authoritative for delivery, identity, key state or time.

Use Python 3.12+, SQLite on local storage, pytest, Hypothesis, TLA+/TLC and a standard-library HTTP relay or in-process transport adapter. No production security claim about Python constant-time execution or memory wiping. Keep core dependency count small. The UI is a later demonstration, not part of the trusted protocol core.

## 4. Wire protocol v1

All integers unsigned big-endian. Exact fixed packet size: 1,072 bytes. No variable-length outer encoding, optional fields or compression. Reject unknown versions; never downgrade.

| Offset | Bytes | Field | Rules |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `EL01` |
| 4 | 1 | version | `1` |
| 5 | 1 | direction | `0`=A→B, `1`=B→A |
| 6 | 2 | reserved | zero (`0x0000`) |
| 8 | 16 | epoch_id | public provisioning identifier; uniqueness rule below |
| 24 | 8 | slot_index | `0` through `N-1`, where `1 <= N <= 2^63 - 1` |
| 32 | 1024 | ciphertext | XOR of fixed plaintext frame and slot pad |
| 1056 | 16 | tag | one-time universal-hash authenticator |

The 32-byte header and 1,024-byte ciphertext form the exact authenticated input `X` (1,056 bytes, 8,448 bits). Header is public; it binds epoch, direction and slot to ciphertext. No implicit routing fields may change interpretation. A receiver MUST verify expected direction, locally `ACTIVE` epoch, and slot range (`0 <= slot_index < N`) before looking up any key or writing any durable state. Slot count `N` per direction MUST satisfy `1 <= N <= 2^63 - 1` (fitting SQLite signed 64-bit integers while rejecting empty `N = 0` vaults). An epoch identifier is not a secret. It is a public lookup label whose only security role is that it is bound into the authenticated header. It MUST be 16 bytes drawn from the operating system's random generator at provisioning time, MUST NOT be taken from vault entropy, MUST match across both complementary packages of a provisioned pair (along with `N` and `profile`), and MUST be unique across every epoch an endpoint has ever activated or retired, with retired epochs retained as tombstones. Import MUST be refused on collision with any `ACTIVE` or `RETIRED` epoch.

Magic and version are both fixed values. A mismatch in either is rejected, and neither check may be relaxed in favor of the other. The transport MUST carry exactly 1,072 bytes per packet with no transformation, and length is checked before any other field.

Plaintext frame (1,024 bytes): byte 0 type (`1`=text; type 2 "opaque data" from v0.1 is removed from v1); bytes 1–2 payload length `L` (`0..1021`); bytes `3..(3+L-1)` payload; remaining bytes zero. Type 1 requires well-formed UTF-8 as defined by RFC 3629: no surrogate code points, no overlong encodings, maximum `U+10FFFF`. NUL and every other scalar value are permitted, no normalization is applied, and an empty payload (`L = 0`) is legal. The sender's pre-allocation validation and the receiver's parser MUST be the same function (the sender encodes text to a 1,024-byte frame and passes it through that parser before allocation), so that a frame an honest sender accepts can never be rejected after authentication. Reject other types and noncanonical padding after authentication. No fragmentation in v1. Future ACK/control messages must receive their own directional slots and are never necessary for cryptographic safety. Packet identifiers are `(epoch_id, direction, slot_index)`.

## 5. Cryptographic construction

### 5.1 Slot layout

For each direction and index, provision 2,112 independent random bytes:

| Field | Bytes | Use |
|---|---:|---|
| P | 1024 | plaintext OTP |
| S | 1072 | Toeplitz matrix seed, first 8575 bits used |
| B | 16 | independent 128-bit tag mask |

The last bit of `S` (`s[8575]`, LSB of byte 1071) is ignored. Bits are numbered MSB-first in each byte; all vectors use this convention. No secret bits overlap across fields, slots, directions or epochs. Never derive one reserve from another. The layout intentionally favors a simple exact security bound over compact authentication key material.

### 5.2 Encryption and authentication

Let `n = 8448`, `t = 128`. Let `s[0..n+t-2]` be the first 8,575 bits of `S`. Define binary Toeplitz matrix `T` with `t` rows and `n` columns by `T[i,j] = s[n-1+i-j]`. All matrix operations are over GF(2). For a plaintext frame `M` and header `H`:

1. `C = M XOR P`.
2. `X = bits(H || C)`.
3. `tag = T X XOR bits(B)`, encoded MSB-first as 16 bytes.
4. Emit `H || C || tag` only after durable outbox commit.

Receiver recomputes tag over the exact received `H || C`, MUST compare using a constant-time comparison API (`hmac.compare_digest` in the Python standard library), and only then decrypts. The reference implementation SHOULD start with direct bit-matrix multiplication as the ground-truth oracle. An optimized pure-Python implementation using arbitrary-precision integer bitwise operations (`((S_int >> (t - 1 - i)) & X_rev).bit_count() & 1` over the 128 rows, where `X_rev` is the bit-reversal of `X` and `S_int` holds `s[0..n+t-2]`) is RECOMMENDED for experiments and latency benchmarks (so pure-Python loop overhead does not obscure SQLite durability costs) and MUST match the direct reference bit-for-bit. Never use HMAC, AES-GCM, SHA-derived pads or conventional Poly1305 as an unnoticed replacement for this construction.

### 5.3 Security argument and limits

For uniform independent `P`, `C` is uniform for every fixed-length `M`. For uniform independent `B`, the tag is uniform conditional on `X` and `T`. Thus the packet content offers perfect secrecy conditional on public header and traffic schedule against a passive adversary, with no later secret disclosure and no plaintext-dependent side channels. Traffic existence, endpoint identifiers, counts, slot indices, and application responses are not hidden. Plaintexts need not themselves be uniformly distributed.

For any nonzero difference vector `D`, `T D` is uniform over 128-bit vectors: choose the first nonzero column of `D` and solve successive rows for 128 distinct seed bits, with other bits fixed. Therefore the masked Toeplitz family is strongly universal: for distinct inputs the pair of tags is independently uniform. A single blind injection or substitution after seeing one genuine tag has probability `2^-128` of passing verification in the ideal model. Replaying the genuine packet is not a forgery. Authentication is probabilistic, not absolute; shared-key holders can impersonate each other and cannot establish public nonrepudiation.

Definitions for the authentication bound (matching `SECURITY_ARGUMENT.md` section 1.1):
- **Genuine packet** for a slot at a given moment: the exact 1,072 bytes that the sender has committed to its outbox for that slot, if that commit has happened by then. Before that commit there is no genuine packet for the slot.
- **MAC check:** one evaluation of the tag comparison at the receiver after durably reserving an attempt on an eligible slot. Submissions discarded before reservation (structural error, non-`ACTIVE` epoch, wrong direction, out-of-range slot, terminal slot, or exhausted slot) are not MAC checks.
- **Non-genuine check:** a MAC check on a packet that is not the genuine packet for its slot at that moment (including any check on an unsealed slot).
- **Bad event `F` (`BAD_MAC_ACCEPT`):** some non-genuine check passes the tag comparison. `F` is defined at the tag check and covers both a forged packet accepted into the inbox and a forged packet that passes the tag check and then fails parsing (`REJECTED_AUTHENTICATED_FORMAT`).

Receiver permits at most `R = 8` verification attempts per slot, counting all attempted MAC checks (genuine or non-genuine), including interrupted attempts. `R = 8` is a provisional baseline with no measured basis; it is to be compared against `R = 256` in Phase 4 on receiver work, reservation latency, lockouts and useful delivery (`DECISION_LOG.md` D-05). Under the assumed observable accept/reject interface, one constructed packet per slot, no wire emission before outbox commit, and independent secrets, a first-success union bound over counterfactual rejection paths (which preserve genuine packet processing and force non-genuine checks to fail) gives `Pr[F] <= Q / 2^128` in the ideal model (`<= Q / 2^128 + delta` with non-ideal vault entropy), where `Q` is the predetermined maximum number of non-genuine MAC checks over all receive slots in the accounting domain. Since every MAC check consumes one attempt, `Q <= R` times the number of receive slots in the domain. For `N` slots per direction and two directions (one epoch of one pair), `Q <= 2 N R`; at `R = 8` and `N = 1,000,000`, `Q <= 1.6 * 10^7` and `Q / 2^128` is about `2^-104.1`. `Q` is a maximum fixed in advance and enforced by `R` and by the provisioned slot count; it is not the count realized in a particular run. Any published bound MUST state its accounting domain (which pairs, epochs and endpoints are counted), the `Q` for that domain, and the joint `delta` for that domain. No online global counter is required when provisioning budgets bound total capacity. A human cryptographic review must validate the adaptive and compositional argument before claiming a proof for the implemented protocol. The protocol cannot offer confidentiality after `F` and arbitrary application-dependent feedback without further analysis; report the bound and separate passive secrecy from active security. A statement of secrecy against an active adversary, with a stopped-coupling proof, is drafted as `SECURITY_ARGUMENT.md` Claim 8; it is not adopted here until that proof has been reviewed by a human cryptographer (`DECISION_LOG.md` D-21).

Everything in this section assumes both endpoints hold bit-identical vault copies. The tag is computed from `S` and `B` over the header and ciphertext, and does not cover the pad. If the two copies of `P` differ, the packet still authenticates and the receiver accepts a frame that differs from the one sent. Section 6 therefore requires a private integrity check of both complete packages.

### 5.4 Test vectors

Commit independently produced vectors for bit order, Toeplitz orientation, XOR and tag. Tiny hand-checkable example (`n = 3`, `t = 2`): `s = 1011` gives `T = [[1,0,1],[1,1,0]]`; `X = 110` gives `TX = 10`; mask `01` gives `tag = 11`. Add a mid-size hand-checkable vector (for example `n = 24`, `t = 16`) that crosses byte boundaries and exercises tag byte order. Add plaintext-frame boundary vectors: `L = 0`, `1` and `1021`, a multi-byte character ending at the last payload byte, UTF-8 BOM preservation (`U+FEFF`), and one vector for each class of invalid UTF-8. Add complete v1 packet vectors from a second independent implementation before interoperability claims. Do not generate both expected and actual values using the same function.

## 6. Provisioning and vault custody

Provisioner creates two role-specific packages containing identical directional secrets, identical `(epoch_id, N, profile)` with `1 <= N <= 2^63 - 1`, complementary roles (`A` and `B`), and a manifest (format version, epoch, role, slot count, sizes, profile, source provenance). A and B physically receive their packages using a trusted process. Both complete packages MUST be verified against the same original manifest by a private integrity check covering `P`, `S` and `B` and their layout. The check values stay inside the secret packages and are never exported, published or logged. The check is intended to detect accidental corruption only (coverage MUST be reported per corruption class tested, not as a probability); it is not information-theoretic authentication, does not detect malicious replacement, and is not a substitute for trusted transfer. It is required because a corrupted pad does not fail closed (section 5.3). Corruption of a vault after import is outside the baseline model unless a later revision adds a check on read.

**Local endpoint role binding (D-26):** Each endpoint MUST establish an immutable local role (`A` or `B`) explicitly at endpoint initialization, independent of any single imported package, and persist it in endpoint metadata (`endpoint_meta`). Every package import—including the first epoch—MUST verify `package.role == endpoint.local_role` and refuse import on mismatch. This prevents accidental delivery of the same role package to both endpoints from causing silent pad reuse.

**Import lifecycle and durability contract (TR-11, AM-37, AM-38):**
- Per endpoint and `epoch_id`, the lifecycle states are `ABSENT`, `STAGED` (package persisted locally, inactive), `ACTIVE`, and `RETIRED`.
- Normal progression is `ABSENT -> STAGED -> ACTIVE -> RETIRED`. A never-activated `STAGED` package (for example, a truncated or corrupt file left by an interrupted import) MAY be explicitly cleaned up (`STAGED -> ABSENT`) or replaced during a fresh import of that `epoch_id`; `ACTIVE` and `RETIRED` are irreversible tombstones.
- Activation spans two stores and cannot be made atomic by a database transaction alone. Before committing `ACTIVE` in the ledger, the importer MUST write the package to a temporary file on the same local filesystem, call `fsync` on the package file, atomically `rename` it to its `STAGED` path, call `fsync` on the containing vault directory, and validate role, sizes, `N` range, layout, and the private integrity check.
- Activation is a single durable ledger transaction and happens at most once per `epoch_id` per endpoint. Its preconditions are: validation succeeded, `package.role == endpoint.local_role`, and `epoch_id` is neither `ACTIVE` nor `RETIRED` at this endpoint.
- A refused or interrupted import leaves no `ACTIVE` epoch. A `STAGED` package found at recovery stays inactive until an explicit import validates or replaces it.
- Recovery MUST re-validate the binding between the ledger and every `ACTIVE` package before use. To avoid leaking functions of vault secrets into logs or public evidence, the ledger-to-package binding SHOULD use a non-secret random `package_binding_id` stored in both the ledger and the local package metadata; if a secret-derived digest is used instead, it MUST be classified as secret custody material and MUST NEVER enter `audit` rows, logs, or public evidence exports.
- Deferred to Phases 2 and 5: the exact integrity-check algorithm, check-value size and placement, per-slot vs whole-package granularity, package file format, original-manifest structure and treatment of role-specific fields, binding encoding, and physical handling procedure. Three constraints are fixed now: check values never leave the secret package or endpoint; no numbered security claim depends on the check; and detection coverage is reported per corruption class tested.

A written provisioning procedure (machine, media, residue handling, copy verification) is a Phase 5 deliverable and a precondition of the RESEARCH profile. A provisioning run that is interrupted discards the epoch; it is not resumed unless resumption is shown not to duplicate or reorder entropy. Do not publish hashes of secret vault contents as part of the public evidence package; even a public digest is a function of the secret and changes the ideal secrecy assumptions.

**Multi-epoch replenishment and local retirement (D-24, D-27):**
- Vaults MUST be immutable in identity, never cloned into a second active sender, never backed up for active reuse, never imported over an `ACTIVE` or `RETIRED` epoch. Provisioning copies and temporary media must be handled as secrets; erasure limitations must be documented.
- Offline replenishment creates a new independent epoch, with no derivation from old secrets. An endpoint MAY hold multiple `ACTIVE` epochs simultaneously (for example, receiving on an older epoch whose send reserve is exhausted while sending on a newer epoch). An endpoint has at most one explicitly designated default `send_epoch_id`; switching send epochs is an explicit operator action (or explicit per-call `--epoch` override), with no silent automatic send rollover across active epochs.
- No remote reset or slot-state negotiation.
- **Epoch retirement (D-24 option a):** Retiring an epoch is local, irreversible, and executed as one durable transaction setting `epochs.status = RETIRED`; that commit is the instant of effect, and the retained `RETIRED` epoch row is the tombstone (no slot state is deleted). Retirement MUST be serialized against **in-memory live operations** on that epoch: it may commit only when no live send operation is between its burn and its seal, no live receive operation is between its reservation and its outcome, and no new outbox transmission dispatch for that epoch is being initiated. Serialization MUST NOT wait on durable `BURNED` or `OPEN` rows (which include abandoned or interrupted slots). From the retirement commit onward, the endpoint MUST perform no action for that epoch: no burn, construction, seal, new outbox transmission initiation (including packets already in the outbox), attempt reservation, MAC check, or acceptance. Every state-changing transaction MUST also re-check `epochs.status == ACTIVE` inside the transaction. Packets already handed to the transport or on the network before retirement are outside local control. Because endpoints retire independently, a live sender can keep spending slots that a retired receiver discards.

Baseline storage may retain secrets on disk; it does not promise forward secrecy against later vault theft. Logical retirement is distinct from physical erasure (SSD wear leveling, WAL, backups, RAM and swap can retain material). No claim of secure deletion from SQLite. An optional later hardware design must independently address these remnants.

## 7. Durable state machine

SQLite tables (conceptual):
- `endpoint_meta(local_role, install_id, default_send_epoch_id)`
- `epochs(epoch_id, role, N, profile, status, binding_id)`
- `tx_slots(epoch_id, dir, slot_index, state, owner_token, op_id)`
- `outbox(packet_id, wire_bytes, local_status)`
- `rx_slots(epoch_id, dir, slot_index, attempt_count, state)`
- `inbox(packet_id UNIQUE, plaintext, received_at)`
- `audit(event_id, event_type, public_identifiers)`

Secret bytes reside in a restricted local vault, never in SQLite tables or event logs.

**Connection, transaction, durability, and process-exclusivity rules (D-08, D-23, AM-39, AM-40):**
- Exactly one write-capable SQLite connection per process, created by a single validating factory. The factory MUST set and read back: (a) a required durable pair (`journal_mode = WAL` with `synchronous = FULL`, or rollback-journal mode with `synchronous = EXTRA`—`synchronous = FULL` alone does not name a durable configuration), and (b) `PRAGMA foreign_keys = ON`. The endpoint MUST refuse to run if any read-back mismatches. Every other connection in the process MUST be opened read-only.
- The database driver MUST be used with no implicit transaction statements; every `BEGIN IMMEDIATE` and `COMMIT` is explicit. Use foreign keys and unique constraints.
- On any `COMMIT` error (`SQLITE_FULL`, `SQLITE_IOERR`, or uncertain outcome), the endpoint MUST NOT assume SQLite rolled back automatically: it MUST explicitly roll back or close and reset the write connection via the validating factory before any further database use.
- The ledger MUST reside on a local, non-network filesystem.
- Exactly one live process per ledger, enforced by an OS-level exclusive lock held for the life of the process on a dedicated lock artifact independent of the SQLite connection (NOT SQLite's `PRAGMA locking_mode = EXCLUSIVE`, so closing and reopening the SQLite connection after an uncertain commit never drops process exclusivity).
- The ledger is bound to a random installation identifier (`install_id`) stored outside the ledger directory (`fsync`'d to disk before being recorded in `endpoint_meta`). The endpoint refuses to start on mismatch or unexpected absence; this catches a ledger moved to another installation, does not catch a copy made elsewhere on the same installation, and is an accident tripwire with no rollback-protection claim. Never restore an old DB automatically.
- At startup, the endpoint MUST run `PRAGMA integrity_check` and cross-table invariant checks (every `SEALED` slot has a matching `outbox` row; every `ACCEPTED` slot has a matching `inbox` row; every `ACTIVE` epoch binds to its validated package and matches `endpoint_meta.local_role`) and fail closed on detectable corruption or inconsistency (R10).
- Durable `audit` table writes MUST NOT occur on pre-check discards (structurally invalid packets, non-`ACTIVE` epochs, wrong direction, out-of-range slots, or terminal/exhausted slots), so total durable ledger writes per epoch remain strictly bounded by `O(N * R)` (R23). Local timestamps are diagnostic only.

### 7.1 Sender

States per `(epoch_id, dir, slot_index)`: `FREE -> BURNED -> SEALED` (terminal allocation states; `SEALED` permits retransmission of existing committed bytes only). `BURNED` without a committed outbox is an irrecoverable gap. Burn and seal are deliberately two transactions: the no-reuse property then depends only on the burn committing before any secret is read. A single transaction covering allocation, construction and outbox insert is not permitted, because a crash after construction and before commit would free the slot and allow a second construction under the same secrets, violating S1. Because allocation is "next unused slot", `FREE` and `BURNED` MAY be represented as one monotonic cursor **per `(epoch_id, direction)`**.

Three ownership mechanisms are distinct (D-22):
1. **Process-instance ownership (`process_token`):** a fresh random token generated at process start, preventing a restarted process from sealing a previous process's `BURNED` slot.
2. **Operation identity (`op_id`):** a fresh per-allocation identifier written durably in the burn row and verified atomically at seal, preventing a different operation in the same process from sealing the slot.
3. **One-shot construction authority:** an in-memory capability minted *only* when a burn `COMMIT` returns cleanly without error. It is never persisted, logged, passed to another operation, renewed, or minted by inspecting durable state (including after an uncertain burn or recovery), and is consumed atomically before the first secret byte (`P`, `S`, or `B`) of that slot is read.

Send procedure (using the designated `default_send_epoch_id` or explicit `--epoch`, with no silent cross-epoch rollover):
1. Validate plaintext locally by encoding the 1,024-byte frame and passing it through the shared frame parser before allocation.
2. In a durable `BEGIN IMMEDIATE` transaction, verify `epochs.status == ACTIVE` for the target epoch, allocate the next unused slot for `(epoch_id, local_send_dir)`, mark `BURNED` with `(process_token, op_id)`, and `COMMIT`. No secret use before `COMMIT` succeeds cleanly. On clean commit, mint the in-memory one-shot construction authority for `(epoch_id, dir, slot_index, op_id)`.
3. Only the live allocating operation holding that unconsumed construction authority may consume it (before reading any secret byte) to construct the packet exactly once. No recovery worker or retry wrapper may reconstruct from plaintext. If construction fails, abandon the slot.
4. In one durable `BEGIN IMMEDIATE` transaction, verify `tx_slots.state == BURNED`, `owner_token == process_token`, `op_id == my_op_id`, and `epochs.status == ACTIVE`; insert exact `wire_bytes` into `outbox`; set `tx_slots.state = SEALED`; and `COMMIT`. If any precondition fails, abort. Do not transmit before `COMMIT` succeeds.
5. Transmit or retry only exact committed `outbox.wire_bytes`, checking `epochs.status == ACTIVE` under the epoch retirement dispatch gate before initiating transmission. ACK status, if later implemented, is advisory and never changes key availability.

On restart, `SEALED` rows of `ACTIVE` epochs can be retransmitted; `BURNED` rows without outbox are permanently abandoned. On a **definitely-failed seal** (e.g., `SQLITE_FULL` rolled back), discard the in-memory `wire_bytes` and abandon the slot—do not retry sealing or re-construct. If any commit result is **uncertain**, roll back or close/reopen the SQLite connection via the validating factory (without releasing the OS process lock) and inspect durable state; never reuse, reconstruct, or mint construction authority for an uncertain slot. An uncertain seal is reported to the caller as a distinct outcome ("may have been queued; check status before resending"), because if the seal did commit, the message may be transmitted on retry, and blindly resending would spend a second slot. Multiple in-process callers serialize allocation onto the single write connection (R06); no multiple active OS processes or cloned ledgers may share state (R14). An atomic outbox ensures ciphertext is durable before network exposure, not exactly-once network delivery.

### 7.2 Receiver

States per `(epoch_id, dir, slot_index)`: `OPEN -> ACCEPTED`, `REJECTED_AUTHENTICATED_FORMAT`, or `LOCKED`. `OPEN` contains a durable `attempt_count` (`0..R`). Terminal slots never verify again.

1. Check exact wire length (1,072 bytes) first, then reject invalid `magic`, `version`, nonzero `reserved` bits, non-`ACTIVE` epoch (`ABSENT`, `STAGED`, or `RETIRED`), wrong `direction` (must equal expected receive direction), or out-of-range `slot_index` (`>= N`). Perform ZERO durable writes (including no `audit` rows) and ZERO key lookups. No allocation of attacker-chosen arbitrary indices.
2. Serialize receiver processing per slot (single receiver worker in v1). If the slot is terminal, discard with ZERO durable writes (including no `audit` rows) and without consulting any key. If `state == OPEN` and `attempt_count == R` (no live check owns it), transition `state = LOCKED` in a durable transaction (checking `epochs.status == ACTIVE`) and reject without consulting any key. Otherwise, in a durable `BEGIN IMMEDIATE` transaction, verify `epochs.status == ACTIVE`, `state == OPEN`, and `attempt_count < R`; increment `attempt_count` by 1; and `COMMIT` before verification. A clean reservation commit mints a one-shot in-memory **receive-check authority** bound to that live operation, consumed before the MAC check and never reclaimed after a crash or error.
3. Consume the receive-check authority and verify the tag using `hmac.compare_digest`. On failure: if `attempt_count == R`, set `state = LOCKED` in a durable transaction (re-checking `epochs.status == ACTIVE`); otherwise keep `OPEN`. No plaintext output. No processing-dependent network response of any kind.
4. On valid tag, decrypt and parse using the shared frame parser. In one durable `BEGIN IMMEDIATE` transaction, re-check `epochs.status == ACTIVE` and `state == OPEN`: if parsing succeeds, insert a uniquely identified `inbox` record and mark `ACCEPTED`; if parsing fails, mark `REJECTED_AUTHENTICATED_FORMAT` with no `inbox` row. No external action before `COMMIT`.
5. If interrupted after attempt reservation but before acceptance or lock write, that attempt is permanently lost (its receive-check authority is not persisted and cannot be reclaimed); a later delivery may accept the genuine packet if attempts remain. Because durable state cannot distinguish an interrupted final attempt from a failed final attempt whose lock write was lost, the recovery rule is stated on durable state: at recovery, with no live operation owning the slot, any slot in an `ACTIVE` epoch whose `attempt_count == R` and whose state is `OPEN` becomes `LOCKED`. This rule applies at recovery (and to non-owned `attempt_count == R` slots in step 2) only; during normal operation `OPEN` with `attempt_count == R` is the legitimate state of the final permitted check while its owning live operation runs.

Receiver-side attempt caps deliberately permit denial of service by exhausting known slot indices. Removing the cap requires a new security accounting model. Invalid tags MUST NOT immediately erase a slot unless the configured cap `R` is reached. Inbox uniqueness gives at-most-once durable insertion; it does not give exactly-once UI notifications, external callbacks, or arbitrary application effects. Those consumers must be idempotent or transactional.

**User surfacing (D-05, D-28):**
- `LOCKED` events and failed-attempt counts MUST be surfaced to the local user, since with no acknowledgements the sender cannot learn that a slot was locked and may waste retry effort on that slot or spend new slots that are also locked.
- Any transition to `REJECTED_AUTHENTICATED_FORMAT` MUST be surfaced immediately to the local user as a **critical security anomaly** (distinct from `LOCKED`) indicating a cryptographic forgery (`F`), post-import pad corruption, or peer fault/compromise, with a recommendation to inspect and retire the epoch.

**Inbox read contract:** reads are idempotent and keyed by packet identifier `(epoch_id, direction, slot_index)`; a separate "seen" marker is advisory. Presentation order is per `(epoch_id, direction)` in `slot_index` order. The receiver never synthesizes the content of a gap, never declares a gap permanent and never waits on one; a delayed valid packet may fill a gap later. No ordering across directions or across epochs is provided.

### 7.3 Crash and rollback assumptions

Supported, **Tier 1** (required to be tested at each instrumented persistence boundary in Phases 3 and 4; evidence pending; kill at arbitrary non-boundary instructions supported by argument): process kill, restart, partial transactions, concurrent in-process callers, disk full, I/O errors returned to the application, duplicate network sends.

Supported, **Tier 2** (by assumption, with partial evidence in Phase 4): operating system crash and power loss on storage that honors flush requests, under the durable SQLite configuration fixed in section 7 and the package `fsync`/directory-`fsync` sequence in section 6. Tier 2 evidence is a deterministic fault-injecting storage layer that discards or reorders unsynced writes, plus whole-VM hard-stop tests as partial integration evidence for one named stack. The committed boundaries these tests aim to protect are:
1. Sender burn commit (loss causes pad reuse);
2. Receiver attempt reservation commit (loss lets adversary exceed `R` checks);
3. Receiver inbox-and-terminal commit (loss allows repeated acceptance of a replayed genuine packet);
4. Epoch retirement and tombstone commit (loss reactivates a retired epoch or permits re-import);
5. Vault package `fsync(file)` + `rename` + `fsync(dir)` prior to SQLite `ACTIVE` commit (loss leaves an `ACTIVE` epoch with a missing or truncated vault).

Unsupported: storage that lies about `fsync`, adversarial disk modification, restoring an old matching DB and vault snapshot, cloning a live endpoint, full OS compromise. Fail closed on detectable inconsistency. A counter kept in the same rollbackable database is not anti-rollback protection. HARDENED profile may use independently trusted monotonic counters with a reviewed crash protocol, or permanently retire an epoch after uncertain recovery. A software-only design cannot reliably detect arbitrary whole-state rollback.

Consequences of rollback, stated so that the exclusion is not mistaken for harmlessness. At the sender: a slot is used twice, which reveals the XOR of the two plaintext frames, and two genuine tags under one key reveal 128 linear equations on the Toeplitz seed. At the receiver: attempt counters are reset, so the adversary gains fresh attempts and the numeric forgery bound no longer holds, and a replayed genuine packet is accepted again. The restored inbox still holds one row per packet, so the repeated acceptance is visible only to a record the rollback does not rewind. Rollback needs no attacker: restoring a backup, reverting a VM snapshot, copying a directory or a file-sync conflict each produce it.

## 8. Relay and availability

Relay accepts opaque fixed-length 1,072-byte packets and exposes bounded queues per configured endpoint. It may provide transport receipt IDs, but these have no cryptographic authority. **Unconditional dequeue/ack rule (AM-35):** client relay fetch, dequeue, cursor-advance, and transport acknowledgment operations MUST NOT depend in existence, content, or timing on packet validation or MAC verification outcomes (for example, dequeue unconditionally on fetch or advance the relay cursor identically regardless of structural rejection, MAC failure, or acceptance).

Client retries from committed `outbox` (for `ACTIVE` epochs only), with bounded retry policy and optional user-triggered resend. Once automatic retries stop, only a user-triggered resend causes another transmission (packets already queued or delayed in transit may still arrive). Each injected packet that passes the header checks on an eligible `OPEN` slot costs the receiver one durable commit, and the relay has no access control; both are availability limits consistent with the threat model. Relay can drop all traffic forever; no unconditional liveness is asserted. Client UI distinguishes queued, submitted to relay and locally received; no claim of remote delivery absent an authenticated application receipt. Even authenticated receipt does not create common knowledge. No shared clock, remote slot cursor, or distributed consensus is required.

## 9. Formal model

TLA+ variables: `txState`, `outbox`, `network` multiset, `rxAttempts`, `rxState`, `inbox` (modeled as a sequence or bag so duplicate insertions are expressible), `liveOperations` (tracking one-shot construction authorities, per-allocation `op_id`, and one-shot receive-check authorities), `epochStatus` (`ABSENT`, `STAGED`, `ACTIVE`, `RETIRED` per endpoint and epoch), and unrewound ghost histories of **construction events**, **seal events**, **committed acceptance events**, and **MAC checks**. No rollback action rewinds a ghost history; they are verification instruments, not a proposed mechanism.

Model cryptography abstractly as an authentic-packet predicate tied to the exact committed `outbox` value (noting that this ideal-MAC abstraction relies on S2—no emission before outbox commit—and that mathematical forgery is separately bounded in `SECURITY_ARGUMENT.md`, not proved by TLC). Include adversary packet injection, mutation, duplication, dropping and reordering; crashes clear volatile operations and authorities; recovery preserves durable state. Model commits as atomic; explicitly state refinement assumptions. Also model: uncertain commit outcomes; epoch import lifecycle (`ABSENT`, `STAGED`, `ACTIVE`, `RETIRED`, including `STAGED` cleanup/replacement); serialized local epoch retirement interleaved with send, receive, and outbox transmission at each endpoint independently (including retirement at the receiver while the sender is live); and the recovery-only lock rule of section 7.2.

Properties are classified explicitly into **state invariants** (over current durable state), **step properties** (over one endpoint transition), and **history properties** (over ghost histories not rewound by rollback):

- **S1 (history):** At most one construction event per `(epoch, direction, slot)` in ghost history, whether sealed or not; and at most one seal event per slot, whose bytes equal the constructed bytes.
- **S2 (step):** Every legitimate sender `Transmit` step emits an exact byte value currently present in `outbox` for an `ACTIVE` epoch.
- **S3 (step/state):** No `BURNED` or `SEALED` slot becomes `FREE`; terminal receive states (`ACCEPTED`, `REJECTED_AUTHENTICATED_FORMAT`, `LOCKED`) and `RETIRED` epoch status are monotonic under endpoint actions.
- **S4 (state):** Every `inbox` entry implies verified authenticity under the ideal-MAC abstraction; no duplicate `packet_id` exists in `inbox`.
- **S5a (state):** Every receive slot satisfies `0 <= attempt_count <= R`.
- **S5b (step):** `attempt_count` never decreases under endpoint actions.
- **S5c (step/history):** Every MAC check consumes a live one-shot receive-check authority granted by a prior committed reservation for that specific receive operation (no unreserved checks, and no reclaiming interrupted reservations after crash).
- **S6 (state):** Direction and epoch isolation; non-`ACTIVE` epochs are never allocated, verified, or accepted; all slot indices satisfy `0 <= slot_index < N`.
- **S7 (step):** Exhaustion and retirement prevent new allocations, constructions, seals, and transmissions; crashes never grant new construction or receive-check authority over `BURNED` slots or interrupted reservations.
- **S8 (step):** No network event alters sender allocation eligibility.
- **S9 (step):** No external application delivery before durable `inbox` commit (model durable insertion, not arbitrary callbacks).
- **H1 (history):** At most one lifetime committed acceptance per `packet_id`.
- **H2 (history):** At most `R` lifetime MAC checks per receive slot.
- **H3 (history):** No MAC check on a slot after it became terminal.

**Conditional liveness and uninterrupted-processing safety (TR-04, AM-41):**
1. *Uninterrupted-processing safety:* If the receiver begins processing (reserves an attempt for) a genuine packet on an `ACTIVE` epoch slot that is `OPEN` with `attempt_count < R`, and that operation runs from reservation to completion without crash, error, or intervening retirement, the packet ends in `inbox` and the slot ends `ACCEPTED`.
2. *Conditional liveness:* Under fair scheduling, for a sealed slot in an epoch that remains `ACTIVE` at the receiver, if the genuine packet keeps being delivered while the slot is `OPEN`, and total attempts consumed by all causes (injected bad tags and interrupted checks from crashes/errors) are bounded below `R` at some step where the receiver reserves for the genuine packet and runs to completion without interruption or intervening retirement, then the packet eventually reaches `inbox`. Do not assert liveness under permanent partition, exhausted capacity, or unbounded receive crashes.

Model small domains (2 directions, 2–3 slots, `R = 1..2`, bounded network multiplicity, 1–2 epochs). Report state counts, depth, configuration, TLC version and any bounds. Each negative control names one mutation, lists every protection it removes, and states exactly which properties must fail and which must keep passing:

| Control | Mutation | Must fail | Must keep passing |
|---|---|---|---|
| Sender rollback | restore earlier sender durable state | S1 | S2 |
| Receiver rollback | restore earlier receiver durable state | H1, H2 (each in its own run without S5b) | S4, S5a |
| Terminal discard removed (inbox uniqueness & cap kept) | receiver checks on terminal `ACCEPTED` slots | H3 | S4, H1, S5a |
| Oracle check (not a design control): terminal discard and inbox uniqueness both removed | as above, with bag `inbox` | S4, H1 | S5a |
| Redundancy check: inbox uniqueness removed alone | remove DB uniqueness check only | none | all |
| Emit before outbox commit | transmit before seal commit | S2 | S1 |
| Construct before burn commit | read secrets before burn commit | S1 | S2 |
| Verification before reservation | MAC check before reservation commit | S5c | S5a |
| Reclaim interrupted reservation | crash after reserve, verify later without reserving | S5c | S5a |
| Construction authority not consumed | allow second construction for burned slot | S1 | S2 |
| Non-atomic allocation (conditional write also removed) | read and write cursor in separate steps unconditionally | S1 | S2 |
| Cloned sender ledger | two instances with separate ledger copies | S1 | per-instance S3 |
| Single-transaction sender | construct before any commit, then crash | S1 | S2 |
| Lost committed burn | durability failure at sender | S1 | S2 |
| Lost committed reservation | durability failure at receiver | H2 (run without S5b) | S5a |
| Unbounded receive crashes | remove crash bound on receive processing | conditional liveness | all safety properties |

Two live senders sharing one correctly serialized ledger are not a negative control. If a predeclared control does not fail, fix the control; do not weaken the model. In Phase 3 the implementation emits public state transitions and sampled traces are checked against the model's next-state relation; this is evidence, not a refinement proof. A finite model check is not a general proof of the code.

## 10. Implementation layout

```
entropy-ledger/
  README.md
  docs/SPECIFICATION.md
  docs/THREAT_MODEL.md
  docs/SECURITY_ARGUMENT.md
  docs/DECISION_LOG.md
  docs/IMPLEMENTATION_PLAN.md
  docs/ROADMAP.md
  docs/REVIEW_FINDINGS.md
  docs/SECOND_REVIEW.md
  docs/SECOND_REVIEW_FOLLOWUP.md
  docs/THIRD_REVIEW.md
  docs/FOURTH_REVIEW.md
  pyproject.toml
  src/entropy_ledger/
    framing.py        # strict canonical parser
    otp.py            # exact-length XOR
    authentication.py # reference & int-bitwise Toeplitz MAC
    provisioning.py   # profile, role, manifest & staged import
    vault.py          # secret access by directional slot
    ledger.py         # validating factory, transactions & state machine
    protocol.py       # send/receive/retire orchestration
    relay.py          # opaque transport with unconditional dequeue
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

Proposed CLI (not implemented):
- `el provision --profile test --slots 4096 --output ./private`
- `el init --role alice --package ./private/alice`
- `el epoch import --package ./private/alice-epoch2`
- `el epoch use --epoch <epoch_id>`
- `el epoch retire --epoch <epoch_id>`
- `el send [--epoch <epoch_id>] --text 'hello'`
- `el receive`
- `el retry`
- `el status`
- `el simulate --seed 42 --scenario hostile-network`

Note on CLI process exclusivity: under section 7, only one live process may hold the OS ledger lock at a time (R14). Concurrent send testing (R06) exercises multiple in-process callers sharing one endpoint instance (or a single local daemon process handling requests). Never accept secret key bytes on command lines or log plaintext by default. Exclude private vaults, DBs, plaintext traces and secrets from version control. Public tests use clearly labeled synthetic fixtures only.

## 11. Verification matrix

| ID | Scenario | Acceptance |
|---|---|---|
| C01 | Known vectors and independent reference (and `int.bit_count()` vs direct bit-matrix) | exact bytes match |
| C02 | Exhaustive tiny Toeplitz family | uniform difference and pairwise tags |
| C03 | Bit flips in header, ciphertext, tag | rejected for selected test vectors; do not infer universal zero forgery probability |
| C04 | wrong direction, non-`ACTIVE` epoch, malformed length, index overflow (`>= N`, `2^64-1`) | safe rejection, zero durable writes, bounded resources |
| C05 | same plaintext twice | distinct allocated slots; do not test ciphertext inequality as an invariant |
| N01 | drop all packets | no reuse, no false receipt |
| N02 | reorder, duplicate, delay | at most one durable inbox row per ID |
| N03 | malicious pre-injection and repeated attempts | bounded durable attempts, explicit lockout surfaced locally |
| N04 | replay old/retired epoch and cross-direction packet | no wrong-epoch or wrong-direction acceptance; zero durable writes |
| N05 | relay dequeue/ack inspection across valid, bad-tag, and malformed packets | relay requests identical in existence, content, and unconditional ordering regardless of MAC outcome |
| R01 | kill before/after burn commit | no exposed reuse |
| R02 | kill after construction before seal commit; definitely-failed seal (`SQLITE_FULL`) | slot abandoned, never reconstructed or retried for sealing |
| R03 | kill after outbox commit before/during send | identical bytes on retry |
| R04 | kill after receiver attempt commit | attempt consumed and never reclaimed, no duplicate insertion; `R` consecutive kills lock slot |
| R05 | kill during/after inbox commit | correct recovery, unique inbox |
| R06 | concurrent in-process send callers sharing one endpoint instance | unique slot allocation serialized on single write connection |
| R07 | disk full/IO errors on commit | fail closed; transaction explicitly rolled back or connection reset; no emission from uncommitted outbox |
| R08 | restore old matching vault and DB at the sender | negative control demonstrates slot reuse (baseline limitation) |
| R09 | exhausted send reserve; retired epoch | no new allocation; retired epoch rejects all send/receive/outbox activity |
| R10 | corrupt/inconsistent detectable ledger (B-tree corruption, `SEALED` without `outbox`, `ACCEPTED` without `inbox`) | startup `PRAGMA integrity_check` and invariant check refuse use |
| R11 | Tier-2 fault-injecting storage discards/reorders unsynced writes at sender burn | no committed burn lost under required configuration |
| R12 | R11 with synchronous commits disabled | negative control: committed burn lost. Under VM hard-stop a surviving control is inconclusive, not a pass |
| R13 | restore old DB at receiver, replay genuine and forged packets | negative control: repeated lifetime acceptance and attempts beyond `R`, shown against an external record |
| R14 | wrong `journal_mode`, `synchronous`, or `foreign_keys`; second OS process; ledger moved to another installation | refuse to start; OS process lock stays held across SQLite connection close/reopen |
| R15 | low-level SQLite driver test: raw second connection attempts write while first holds `BEGIN IMMEDIATE` | blocked; no implicit transaction escapes |
| R16 | Tier-2 fault-injecting storage at receiver attempt reservation | no acknowledged reservation lost under required configuration |
| R17 | Tier-2 fault-injecting storage at receiver inbox-and-terminal commit | committed acceptance survives; uncommitted commit recovers atomically with no delivery |
| R18 | Tier-2 fault-injecting storage at epoch retirement and tombstone commit | committed retirement survives; re-import of `epoch_id` refused after recovery |
| R19 | receiver-side Tier-2 negative control with synchronous commits disabled | lost reservation causes `> R` lifetime checks, and lost acceptance causes repeated acceptance, each shown against an external record |
| R20 | in-process double construction: second operation, or same operation after failed/uncertain seal, or after uncertain burn | refused before any secret byte is read (verified via instrumented vault read counter); wrong `op_id` refused at seal |
| R21 | connection factory & per-connection pragmas | API refuses second write-capable connection; factory reads back `journal_mode`, `synchronous`, `foreign_keys`; negative control with unsafe raw secondary write loses a commit under fault layer while primary reads valid |
| R22 | serialized epoch retirement during burn..seal, reserve..outcome, and active outbox | retirement waits for in-flight live operation (never deadlocks on durable abandoned `BURNED`/`OPEN` rows); zero secret reads, state changes, or new outbox dispatches after commit |
| R23 | flood of structurally invalid, non-`ACTIVE` epoch, and terminal/locked-slot packets | zero durable `audit` or state rows written; DB size stays bounded |
| P01 | one bit flipped in `P`, in `S`, in `B` of one package | import refused in each case; with integrity check bypassed and a frame-preserving pad mutation (e.g. `A` to `@`), altered plaintext is accepted (negative control) |
| P02 | role mismatch against local endpoint role; `N = 0`; crash between package write and ledger activation (`STAGED` recovery & replacement); duplicate `ACTIVE`/`RETIRED` `epoch_id` | mismatched role, `N = 0`, and duplicate `ACTIVE`/`RETIRED` refused; `STAGED` stays inactive until validated/replaced |
| P03 | Tier-2 fault-injecting storage between vault file write, directory rename, and SQLite `ACTIVE` commit | no `ACTIVE` epoch with missing/truncated vault file when file+dir `fsync` enabled; negative control without `fsync` demonstrates lost vault file |
| X01 | rejection classes: (a) structurally invalid or non-`ACTIVE` epoch; (b) bad tag on eligible `OPEN` (`count < R`) slot; (c) bad tag or replay on terminal or exhausted (`count == R`) slot; (d) good tag with unparseable frame on eligible `OPEN` slot (under ideal MAC, reachable only via faulty sender or forged-tag test fixture); (e) verification interrupted after reservation | respectively: (a) zero durable writes; (b) exactly one attempt consumed (`OPEN`, or `LOCKED` at `R`); (c) zero MAC checks, zero attempt increments, zero inbox writes (unowned `OPEN` at `R` may transition to `LOCKED`); (d) slot terminal `REJECTED_AUTHENTICATED_FORMAT`, zero inbox rows, critical anomaly surfaced; (e) reserved attempt stays permanently consumed |

Use Hypothesis stateful tests with seeded traces and shrinking; simulator must log public IDs, fault events and results, not secrets. Test real subprocess kill at persistence boundaries, not just mocked exceptions. Run on Linux and Windows where filesystem guarantees can be documented. No assertion that empirical absence of forgeries proves the 128-bit bound.

## 12. Experiments and metrics

Predeclare scenarios: clean; 10/30/60/100% independent drop; burst loss; duplication; reorder; prolonged partition; targeted injection and slot exhaustion; crash at each instrumented boundary; concurrent in-process allocation. Use fixed seed sets, independent holdout seeds, and negative controls. Suggested initial gate: 100 seeds × 1,000 actions per randomized scenario plus exhaustive small-state model checks and one real process-kill case per boundary/platform; revise only with documented rationale. Phase 4 sweeps and D-05 `R = 8` vs `R = 256` benchmarks SHOULD use the bit-identical `int.bit_count()` Toeplitz implementation (section 5.2) so measurements reflect SQLite durability and protocol behavior rather than pure-Python nested-loop overhead. Record attempted, burned, sealed, sent, received, accepted, rejected, locked and abandoned slots; unique deliveries; invariant violations; bytes of entropy provisioned/consumed per accepted payload byte; p50/p95 latency; throughput; DB durability overhead; test versions and hashes of public fixtures/results. Distinguish attempts from original seals and valid retransmissions.

Capacity: `N = 1,000,000` slots per direction requires 4,224,000,000 secret bytes per endpoint, approximately 4.224 GB decimal (both directions). Maximum application payload is 1,021,000,000 bytes per direction if every slot is filled and delivered. Minimum secret cost is `2112/1021 ≈ 2.07` bytes per useful byte at full utilization, excluding wasted slots and metadata. A 100-byte message burns 2,112 bytes. Wire cost is 1,072 bytes per packet excluding transport. Fixed framing hides exact within-frame length but not message count or timing. Padding and dummy traffic consume entropy and are optional future experiments.

## 13. Delivery gates

| Phase | Deliverables | Exit condition |
|---|---|---|
| 0 | Specification, threat model, security argument, decision log | independent review of construction, attack bound, assumptions and wire layout. Ruling 2026-12-01 (D-20): AI reviews (now four passes) do not satisfy this. Phase 1 modelling and TEST-profile work may proceed under D-20 once v0.3-draft is frozen, since they handle no secrets; review by a human cryptographer is required before any RESEARCH claim |
| 1 | Formal model and negative controls | bounded TLC checks pass; expected unsafe variants fail with saved counterexamples |
| 2 | Primitives, parser and provisioning | independent vectors; exhaustive tiny tests; `int.bit_count()` matches reference bit-for-bit; no secret logs |
| 3 | Ledger, client and relay | two clients communicate with synthetic vault; durable invariants, trace checking, and Tier-1 crash tests pass |
| 4 | Fault harness and experiments | preregistered test matrix (including Tier-2 sender, receiver, retirement, and package durability) passes; reproducible evidence and limitations |
| 5 | Demo and physical entropy feasibility | clear distinction between TEST and RESEARCH profiles; reviewed provisioning process |
| 6 (optional) | Hardware anti-rollback and erasure research | separate threat model and evidence; no inherited guarantees without validation |

No real sensitive traffic during phases 0–5. A failed security invariant blocks advancement. Record failures, not just successful runs. Require review before changing wire format, authentication algorithm, attempt caps or threat assumptions.

## 14. Research questions and design decisions

Q1: Can irreversible local allocation eliminate coordination-dependent secrecy failures? Q2: How much entropy is lost under adversarial delivery and crashes? Q3: Which guarantees require trusted persistence rather than protocol changes? Q4: Can a smaller polynomial universal hash reduce key cost without making the proof or implementation overly fragile? Q5: How can physical provisioning and replenishment be made practical without hidden computational assumptions?

Decisions made for this draft: two endpoints only; fixed 1 KiB frames; exact Toeplitz authentication rather than compact polynomial MAC; eight attempts per slot (provisional, to be measured against 256); one receiver worker; SQLite and Python; explicit omission of ACKs in v1; no active-vault backup/restore; no hardware in baseline. Owner rulings of 2026-12-01 (D-03, D-05, D-07, D-13 to D-16, D-18, D-20, D-21) and 2026-12-05 (D-17, D-22 to D-28) are recorded in `DECISION_LOG.md`; defaults not ruled on there remain proposed engineering defaults. They are intentionally conservative for verification and can be changed by documented review.

## 15. Primary literature and review anchors

- C. E. Shannon, Communication Theory of Secrecy Systems (1949), https://www.cs.virginia.edu/~evans/greatworks/shannon1949.pdf: perfect secrecy and key entropy.
- M. N. Wegman and J. L. Carter, New hash functions and their use in authentication and set equality (1981), DOI 10.1016/0022-0000(81)90033-7: universal hashing and information-theoretic authentication.
- M. J. Fischer, N. A. Lynch and M. S. Paterson, Impossibility of Distributed Consensus with One Faulty Process (1985), DOI 10.1145/3149.214121: limits of deterministic asynchronous consensus; not a claim that this protocol implements consensus.

The Fischer, Lynch and Paterson result assumes reliable message delivery. It is kept as context, but it is not the result behind this document's statements about unreliable channels and common knowledge; those rest on the following.

- E. A. Akkoyunlu, K. Ekanadham and R. V. Huber, Some constraints and tradeoffs in the design of network communications (SOSP 1975), DOI 10.1145/800213.806523, and J. Gray, Notes on Data Base Operating Systems (LNCS 60, 1978), DOI 10.1007/3-540-08755-9_9: the two generals problem.
- J. Y. Halpern and Y. Moses, Knowledge and common knowledge in a distributed environment (JACM 37(3), 1990), DOI 10.1145/79147.79161: common knowledge is not gained over unreliable communication.
- H. Krawczyk, LFSR-based Hashing and Authentication (CRYPTO 1994, LNCS 839, 129-139): Toeplitz hashing with a fully random matrix, which is the construction of section 5. The LFSR-generated variant in the same paper is not used here.
- D. J. Bernstein, Stronger security bounds for Wegman-Carter-Shoup authenticators (EUROCRYPT 2005, LNCS 3494, 164-180), and C. Portmann, Key recycling in authentication (IEEE Trans. Inf. Theory 60(7), 2014), arXiv:1202.1229: multi-attempt bounds and the recycled-key variant left as open research (`DECISION_LOG.md` D-03).
- NIST SP 800-90B (2018), and the leftover hash lemma (Impagliazzo, Levin and Luby, STOC 1989, DOI 10.1145/73007.73009): entropy source practice and information-theoretic extraction, for the RESEARCH requirements in section 2.
- SQLite documentation on `PRAGMA synchronous`, `PRAGMA foreign_keys`, and atomic commit testing, sqlite.org: the durable configuration in section 7 and the fault-injection method in section 7.3.

Which of these were read in the source and which were confirmed at the bibliographic level only is recorded in `REVIEW_FINDINGS.md` section 5.

The specific wire format, state machine, Toeplitz instantiation and security argument above are proposed for this POC, not extracted from a standardized protocol. They have been reviewed four times by AI reviewers and by no human cryptographer; they have not been formally checked or executed. Human cryptographic review must cover adaptive verification, receiver side effects, persistence refinement and entropy assumptions before security claims are promoted.

## 16. Changes from v0.1

v0.1 is commit `de5a170`. Amendment and finding numbers refer to `REVIEW_FINDINGS.md`; decisions to `DECISION_LOG.md`. The owner ruled on the open decisions on 2026-12-01.

| Amendment | Sections changed | Disposition in v0.2 |
|---|---|---|
| AM-01 | 2 | Applied: preconditions for the RESEARCH profile (D-15) |
| AM-02 | 2, 5.2, 7.2 | Applied: timing split; constant-time comparison is MUST; no receiver response (D-13) |
| AM-03 | 7, 7.3, 11 | Applied: two crash tiers, durable configuration as a pair, startup check, rows R11, R12, R14, R15 (D-14) |
| AM-04 | 7, 7.3, 9, 11 | Applied: rollback consequences, exclusive lock, installation binding, local filesystem, row R13 |
| AM-05 | 5.3, 7.2, 14 | Applied: R=8 marked provisional; lock events surfaced locally (D-05) |
| AM-06 | 7, 7.1 | Applied: one live process, seal precondition with owner token, uncertain-seal outcome |
| AM-07 | 4 | Applied: `epoch_id` source and uniqueness, tombstones |
| AM-08 | 5.3 | Not applied: held until the Claim 8 proof is reviewed (D-21). A pointer was added |
| AM-09 | 4, 5.4 | Applied: UTF-8 rule, shared validator, boundary vectors; type 2 removed (D-16) |
| AM-10 | none | Not applied: optional and not ruled on |
| AM-11 | 15 | Applied as additions: the v0.1 entries are kept and the Fischer-Lynch-Paterson entry is qualified |
| AM-12 | 9 | Applied: extra model actions, ghost histories, history properties, negative controls, trace checking |
| AM-13 | 5.3, 6, 11 | Applied: identical-copies assumption, integrity check, activation order, provisioning procedure, rows P01, P02 |
| AM-14 | 5.3 | Applied in the form ruled under D-07: accounting domain, `Q` and `delta` stated with every bound; no fixed ceiling |
| AM-15 | 4, 5.4 | Applied: magic and version, exact length, mid-size vector |
| AM-16 | 7.2, 8 | Applied: recovery-only lock rule; liveness premise |
| AM-17 | 7.2 | Applied: inbox read contract and ordering |
| AM-18 | 7 | Applied: burn-first rationale; cursor permitted, not required |

Also changed in v0.2: section 10 listed the documents under `docs/` (D-18); section 11 gained row X01 for the rejection classes; section 13 recorded the Phase 0 gate ruling (D-20).

## 17. Changes from v0.2

v0.2 is commit `303cd09`. Amendments AM-19 to AM-30 come from `THIRD_REVIEW.md` (2026-12-04); AM-31 to AM-43 come from `FOURTH_REVIEW.md` (2026-12-05, incorporating `SECOND_REVIEW_FOLLOWUP.md` RF-04). Owner rulings D-17 and D-22 to D-28 are recorded in `DECISION_LOG.md`.

| Amendment | Sections changed | Disposition in v0.3 |
|---|---|---|
| AM-19 | 5.3 (pointer unchanged) | Claim 8 stopped-coupling proof updated in `SECURITY_ARGUMENT.md`; AM-08 remains held (D-21) |
| AM-20 | 5.3, 9, 11 (X01) | Applied: unified definitions of genuine packet, MAC check, non-genuine check, `F` (`BAD_MAC_ACCEPT`), and `Q`; ideal-MAC tied to committed `outbox` |
| AM-21 | 7.3, 11 (R11, R12, R16–R19) | Applied: Tier-2 persistence covers sender burn, receiver reservation, inbox+terminal, and retirement/tombstone |
| AM-22 | 8, 9 | Applied (tightened by AM-41): uninterrupted-processing safety + crash-bounded conditional liveness + unbounded-crash control |
| AM-23 | 9 | Applied (tightened by AM-41): state/step/history classes, S5 split (`S5a`/`S5b`/`S5c`), named histories (`H1`–`H3`), explicit negative-control table |
| AM-24 | 7, 7.1, 9, 11 (R20) | Applied (D-22): one-shot in-memory construction authority + durable per-allocation `op_id`; S1 restated over construction events |
| AM-25 | 7, 11 (R14, R15, R21) | Applied (D-23, expanded by AM-39): single write-capable connection via validating factory; other connections read-only |
| AM-26 | 2 | Applied (tightened by AM-32): joint domain `delta` added once per experiment; explicit composition conditions replacing unconditional sum |
| AM-27 | 6, 7.1, 7.2, 9, 11 (R09, R18, R22) | Applied (D-24, tightened by AM-36): serialized local retirement, inert after commit, `RETIRED` row as tombstone |
| AM-28 | 1 | Applied (D-25): `SPECIFICATION.md` declared sole normative document |
| AM-29 | 6, 9, 11 (P01, P02) | Applied (tightened by AM-37): import state contract (`ABSENT`, `STAGED`, `ACTIVE`, `RETIRED`), deferred choices, three constraints, frame-preserving P01 control |
| AM-30 | 2, 6, 7.2, 7.3, 8 | Applied: narrowed overbroad wording on receiver responses, check detection, locked-slot retries, Tier-1 test status, and resend delivery |
| AM-31 | 9 (`SECURITY_ARGUMENT.md` 2, Claims 1/4/5/6) | Applied: S2 (no emit before commit) and A5 required explicitly; noted TLA+ ideal-MAC reliance on S2 |
| AM-32 | 2 (`SECURITY_ARGUMENT.md` Claims 5–8) | Applied: joint seed independence over `(raw blocks, side information)` and proof tightenings in `SECURITY_ARGUMENT.md` |
| AM-33 | 4, 6, 7, 10, 11 (P02) | Applied (D-26): immutable local endpoint role (`A`/`B`) checked on every import; complementary pair invariant |
| AM-34 | 6, 7, 7.1, 7.2, 10 | Applied (D-27): per-`(epoch_id, direction)` cursors and inbox order; designated `default_send_epoch_id` without silent rollover; step-1 rejects all non-`ACTIVE` epochs |
| AM-35 | 8, 11 (N05) | Applied: relay dequeue/ack MUST NOT depend on validation or MAC verification outcomes |
| AM-36 | 6, 7.1, 7.2, 11 (R22, X01) | Applied (D-24, D-28): critical user surfacing for `REJECTED_AUTHENTICATED_FORMAT`; retirement waits only on in-memory live operations and gates outbox dispatch |
| AM-37 | 4, 6, 7.1, 11 (R02, P02) | Applied: abandon on definitely-failed seal; never mint capability from durable state; `STAGED` cleanup/replacement; `1 <= N <= 2^63 - 1` |
| AM-38 | 6, 7.3, 11 (P03) | Applied: atomic temp-file + `fsync(file)` + `rename` + `fsync(dir)` before SQLite `ACTIVE` commit; non-secret binding ID / secret-custody rule for digests |
| AM-39 | 7, 10, 11 (R06, R10, R14, R15, R21) | Applied: factory sets & reads back `PRAGMA foreign_keys = ON`; OS process lock independent of SQLite connection; commit-error cleanup; startup `PRAGMA integrity_check` + cross-table invariants; R06/R14/R15 disambiguated |
| AM-40 | 7, 7.2, 11 (R23) | Applied: forbid durable `audit` writes on pre-check discards (`O(N * R)` write bound) |
| AM-41 | 9 | Applied: all S1–S9 classified (S2 is step); `S5c` one-shot receive-check authority; lost-reservation control run without `S5b`; liveness anchored at reservation step |
| AM-42 | 11 (X01) | Applied (RF-04): slot-state eligibility preconditions and terminal/exhausted classes added to X01 |
| AM-43 | 5.2, 12 | Applied: pure-Python `int.bit_count()` Toeplitz implementation recommended for Phase 4 sweeps/benchmarks, verified bit-for-bit against reference |

No security guarantee is weakened from v0.2, and no unreviewed cryptographic claim is promoted (AM-08 remains held under D-21).
