# Entropy Ledger: Phase 0 Review Findings

**Reviewed:** SPECIFICATION.md v0.1-draft (commit de5a170) | **Review date:** 2026-12-01 | **Status:** for owner review | **Revised:** 2026-12-01 after SECOND_REVIEW.md (section 8 lists what changed)

## 1. How to read this

The specification was reviewed from three positions: a cryptographer trying to break the confidentiality and authentication arguments, a distributed systems engineer trying to cause slot reuse or duplicate delivery through crashes, concurrency and rollback, and a formal verification specialist asking whether the planned model and tests can support the claims made. The specification was treated as a proposal to be tested, not as a source of truth.

**Reviewer limits.** This review was produced by an AI assistant in one session. Proofs were checked by hand; no code was run and nothing was machine-checked. It does not replace review by a human cryptographer, and it should not be counted as the "independent review" that the Phase 0 exit condition calls for unless the owner decides that it does (decision D-20).

**Severity**

- **High**: a stated security claim is unsupported or false as written, or a planned verification step cannot detect the failure it exists to detect. Must be resolved, or the claim withdrawn, before the phase that depends on it.
- **Medium**: an ambiguity or gap that a reasonable implementation could resolve in an unsafe way, or a significant availability or cost problem.
- **Low**: a hazard with limited effect, or a clarity problem.
- **Info**: confirmed correct, or context.

**Category**

- **MATH**: a mathematical limitation. True of any implementation; can be stated but not fixed.
- **IMPL**: an implementation or specification defect. The text permits or invites a wrong implementation.
- **ASSUME**: an unsupported assumption. The claim depends on something not established and in some cases not establishable.
- **IMPROVE**: a proposed improvement. Not a defect.

## 2. Summary

| ID | Sev | Cat | Finding |
|---|---|---|---|
| F-01 | High | ASSUME | RESEARCH profile entropy conditioning is unspecified, and standard conditioners are computational |
| F-02 | High | ASSUME, IMPL | Timing is granted to the adversary but the forgery bound assumes one-bit feedback |
| F-03 | High | IMPL | Durability is a security property here, and the test matrix cannot detect its absence |
| F-04 | High | ASSUME | Rollback and cloning need no attacker; receiver-side consequences are not stated |
| F-05 | Medium | IMPL | R = 8 lets a cheap injector silently and permanently destroy slots; the value has no stated basis |
| F-06 | Medium | IMPL | Sender slot ownership, recovery races and uncertain commits are underspecified |
| F-07 | Medium | IMPL | epoch_id generation and uniqueness scope are underspecified |
| F-08 | Medium | MATH | Secrecy against an active adversary is statistical, not perfect; the spec's wording blurs this |
| F-09 | Medium | IMPL | Sender and receiver frame validation can diverge; "valid UTF-8" is not defined |
| F-10 | Medium | IMPL | The formal model omits the transitions most likely to hide bugs |
| F-11 | Medium | ASSUME | Literature anchors do not cover the construction or the claims actually made |
| F-12 | Medium | IMPROVE | Per-slot Toeplitz seeds roughly double entropy cost compared with a recycled hash key |
| F-13 | Medium | ASSUME | The provisioner is the most trusted component and the least specified |
| F-14 | Low | MATH | The cumulative forgery bound has no lifetime budget |
| F-15 | Low | MATH | Used pads are retained, so there is no forward secrecy even on a best-effort basis |
| F-16 | Low | IMPL | The inbox consumption contract is undefined |
| F-17 | Low | IMPL | Relay and receiver resource exhaustion |
| F-18 | Low | IMPL | Wire format: redundant version indicators, thin test vectors |
| F-19 | Low | IMPL | The liveness premise is not tied to the retry policy; receiver lock-on-recovery rule is implicit |
| F-20 | Low | IMPROVE | Sender state can be one monotonic cursor; rationale for the BURNED state should be recorded |
| F-21 | Low | IMPL | Python sqlite3 transaction handling can silently defeat BEGIN IMMEDIATE |
| F-22 | Info | n/a | Core construction and the consensus-independence claim: confirmed, with stated conditions |

No finding shows the core construction (one-time pad plus masked Toeplitz tag, with sender-only allocation) to be mathematically wrong. The High findings are all about the distance between the mathematical model and anything that can be built and tested.

## 3. Findings

### F-01 (High, ASSUME): entropy conditioning in RESEARCH is unspecified and standard conditioners are computational

**Spec:** section 2 profile table ("independently sampled, conditioned and assessed physical entropy"), section 2 last paragraph, section 6.

The whole purpose of the project is to avoid computational assumptions. The specification forbids a "computational expander" from substituting for fresh randomness, but it does not say how raw physical samples become vault bytes. Raw output of physical sources is biased and correlated, so some conditioning is unavoidable. The conditioning components in common use (cryptographic hash functions, block-cipher constructions, HMAC) produce output whose uniformity is a computational or heuristic claim. If one of them is used, the RESEARCH profile quietly reintroduces exactly the kind of assumption the project exists to avoid, even though no "expansion" took place.

An information-theoretic alternative exists (seeded randomness extraction, where a universal hash with an independent uniform seed is applied to a source with a known amount of min-entropy), but it has three costs the spec does not mention:

- It needs a lower bound on the source's min-entropy. Min-entropy measures the probability of the single most likely output, which is the quantity an adversary's best guess depends on. It cannot be measured from samples with certainty; it comes from a physical model of the device. That model becomes the root assumption of the whole system.
- It consumes more raw entropy than it outputs; the loss grows with the required closeness to uniform.
- It needs a uniform seed that is independent of the source, which is a bootstrapping problem.

The statement in section 2 that a statistical distance delta worsens any bound by at most delta is correct (SECURITY_ARGUMENT Claim 7). The gap is that nothing in the spec produces a delta.

**Effect:** the "conditional information-theoretic argument" allowed for RESEARCH has no demonstrated physical realization. The conditional mathematics is meaningful on its own (it says what follows if the keys are ideal), but nothing yet connects a physical source to that premise. Phases 1 to 4 are unaffected because they run in TEST.

**Proposal (AM-01):** state that RESEARCH cannot be entered until a provisioning document specifies the source, its min-entropy model with justification, an information-theoretic extractor with its error, and the resulting delta for the whole vault. State explicitly that passing statistical test suites is a rejection filter and contributes nothing to delta. Forbid justifying uniformity in RESEARCH by computational indistinguishability, by a random-oracle heuristic, or by a conditioner's label alone, and require the actual extractor theorem, source model, side-information model, seed assumptions and full-vault error accounting. Hashing as such is not forbidden: a seeded universal hash is exactly the information-theoretic extractor described above.

### F-02 (High, ASSUME and IMPL): timing is granted to the adversary but the bound assumes one-bit feedback

**Spec:** section 2 ("observe timing ... and any exposed verification outcomes" versus "side channels ... outside the baseline model"), section 5.2 ("constant-time comparison API where available"), section 5.3.

The multi-attempt forgery bound (SECURITY_ARGUMENT Claim 5) is valid only if each attempt returns one bit. Section 2 gives the adversary timing. A direct Python bit-matrix multiplication can take time that depends on the secret seed (no implementation exists yet, so this is a risk and not an observation), and a non-constant-time tag comparison would reveal how many leading bytes matched. With eight attempts per slot a matching-prefix leak does not hand over a forgery, but the bound Q / 2^128 would no longer be the right number and no replacement is offered.

There is also a wording weakness: "where available" allows an implementation to fall back to an ordinary comparison. In Python a constant-time comparison is always available in the standard library.

**Proposal (AM-02):** resolve the contradiction as set out in THREAT_MODEL section 3.2. Make constant-time tag comparison a MUST. Require that the receiver gives no network-visible response to any received packet. State the residual: secret-dependent timing of verification is not controlled in Python, and the bound is conditional on the adversary not observing it.

### F-03 (High, IMPL): durability is a security property and the test matrix cannot detect its absence

**Spec:** sections 7, 7.3, 11 (R01 to R07), 12.

In this design a lost commit is a security failure, not a data-loss event. If a burn commit is acknowledged, the slot is used and its packet transmitted, and the burn is then lost (alone, or together with the later seal commit), the slot looks free after restart and will be used for a second message: the pad is used twice. Losing only the seal commit while the burn survives does not cause reuse; the slot is abandoned and its message can no longer be retransmitted. Tests must therefore aim at loss of the burn.

Every recovery test in the matrix kills a process or injects an I/O error. A killed process loses nothing that it wrote, because the operating system still holds the data and writes it out. So these tests pass identically whether the database is configured for full synchronous commits or for none. The matrix therefore gives no evidence for the one configuration setting that the safety argument depends on, and the spec does not say whether power loss is a supported crash at all. "Verified local filesystem behavior" is required but no way of verifying it is given.

The configuration itself is also underspecified. The spec names `synchronous=FULL` but no journal mode, and SQLite's own documentation says that setting is durable in WAL mode but possibly not in rollback-journal mode (section 5.3).

**Proposal (AM-03):** adopt the two crash tiers in THREAT_MODEL section 6. Add to the matrix:

- (a) A deterministic fault-injecting storage layer underneath SQLite that can discard or reorder writes that were never synced. This is the method SQLite documents for its own crash testing. Under this layer a negative control with synchronous commits disabled must show a lost burn commit, which is what proves the test can see the failure.
- (b) Whole-machine hard-stop tests (a VM killed from the hypervisor) at each persistence boundary, kept as partial integration evidence for one named software stack. A hard stop of the guest does not necessarily destroy data the host has already accepted, so under (b) a negative control that happens to survive is inconclusive. It is not evidence that the unsafe setting is safe.
- (c) A startup check that refuses to run unless the database reports the required journal mode and synchronous setting.

For every fault test, record exactly which volatile layers the fault destroys. None of this is evidence about a physical disk's write cache.

### F-04 (High, ASSUME): rollback and cloning need no attacker; receiver consequences are not stated

**Spec:** sections 6, 7.3, 11 (R08).

The spec is honest that software cannot detect whole-state rollback. Two things are missing.

First, the consequences for the receiver are never stated. The negative control R08 and the model's rollback action are framed around the sender (violating S1). A rolled-back receiver has its attempt counters reset, which gives the adversary fresh attempts and removes the numeric forgery bound, and it will accept a replayed genuine packet again. The restored inbox still holds at most one row for that packet, so the failure is a repeated acceptance over the endpoint's lifetime, and it is visible only to a record that the rollback does not rewind. These are different failures from pad reuse and need their own statement and negative control.

Second, the consequence of sender reuse is understated. Besides revealing the XOR of two plaintext frames, two genuine tags under one key reveal 128 linear equations on the Toeplitz seed.

The practical concern is that rollback does not need an attacker. A backup restore, a VM snapshot revert, a copied directory or a file-sync conflict each silently produce it, and the only defence in the spec is an instruction to the operator. That rollback is the likeliest route to failure is this reviewer's judgment, not a measurement.

**Proposal (AM-04):** state receiver rollback consequences in section 7.3 and add a receiver-rollback negative control to sections 9 and 11, built on ghost histories that the rollback action does not rewind (see F-10). Add cheap, explicitly non-guaranteeing tripwires: bind the ledger to a random installation identifier stored outside the database directory and refuse to start on mismatch; hold an exclusive lock for the life of the process; refuse to open a ledger on a network filesystem where that can be determined. Document each as catching accidents only, and state exactly which accidents. The installation identifier catches a ledger copied to a different installation. It does not catch a copy made elsewhere on the same installation, and two such copies can each take their own process lock. Catching that case would need a registry of authorized ledger locations, which is a separate design choice and must not turn into an implied HARDENED claim.

**Proposal (AM-10, optional):** the receiver can keep the ciphertext it accepted for each slot (it is public) and raise a local alarm if different bytes later arrive for an accepted slot. It must not verify the new tag, since that would be an uncounted attempt, so the alarm cannot distinguish sender reuse from adversarial noise. Value is limited; listed for the owner to accept or decline.

### F-05 (Medium, IMPL): R = 8 lets a cheap injector silently and permanently destroy slots

**Spec:** sections 5.3, 7.2, 14.

The spec accepts denial of service by slot exhaustion. What it does not weigh is how cheap and how silent it is. Eight junk packets (about 8.6 kB) permanently lock a slot, including a slot the sender has not used yet. An adversary who can only inject, and cannot drop, can lock an entire direction of 10^6 slots with about 8.6 GB of traffic. The sender has no acknowledgements and keeps spending pad on messages that can never be accepted. No signal reaches either user unless the receiver's UI surfaces lock events.

The value 8 has no stated derivation. The forgery bound is linear in R and has a great deal of room:

| R | Q for N = 10^6, both directions | Bound | Traffic to lock one slot |
|---:|---:|---:|---:|
| 8 | 1.6 * 10^7 | 2^-104.1 | 8.6 kB |
| 256 | 5.1 * 10^8 | 2^-99.1 | 274 kB |
| 65,536 | 1.3 * 10^11 | 2^-91.1 | 70 MB |

The table counts attacker bytes only. A larger R also permits proportionally more durable reservations and MAC evaluations per targeted slot (the reference MAC touches 8448 * 128 = 1,081,344 matrix entries per attempt), and receiver throughput is unmeasured. The per-packet cost to the receiver is the same at any R; what R changes is how much work an injector can force before the slot is lost for good. Neither 8 nor any larger value has a measured basis.

**Proposal (AM-05):** treat R as an explicit tunable. Keep 8 as a provisional baseline and compare 8 against 256 in Phase 4 on receiver work, reservation latency, lockouts and useful delivery (decision D-05). A malicious relay can suppress delivery at any R, so a larger R helps only against adversaries limited to injection. Require the receiver to surface lock events and failed-attempt counts to the local user. Note that the legitimate packet also consumes an attempt, so R = 1 would make every interrupted receive fatal for that slot.

### F-06 (Medium, IMPL): sender slot ownership, recovery races and uncertain commits

**Spec:** section 7.1.

- "Only the live allocating operation may use this slot" is not enforceable as written. Nothing in the tables records which operation owns a BURNED slot. If two processes share a ledger (which SQLite permits and which is not the same thing as cloning), one process's restart recovery cannot tell another process's in-flight slot from an abandoned one.
- "BURNED rows without outbox are abandoned" is an interpretation, not a state. If an implementation adds an ABANDONED state, the seal transaction must check that the slot is still BURNED and still owned by the caller, or a slow operation could seal a slot that recovery has already written off.
- "If commit result is uncertain, close connection and inspect durable state" does not say what the caller is told. If the seal did commit, the message will be transmitted on the next retry pass even though the caller saw an error, and a caller who retries sends the message twice in two slots. This is safe for key use but is a duplicate at the application level, and the spec's discussion of exactly-once covers only the receiver.

**Proposal (AM-06):** require a single live process per ledger, enforced by an exclusive lock held for the process lifetime, with in-process serialization of senders. Define the seal transaction's precondition (state is BURNED and the slot was burned by this process instance, identified by a per-start random token). Define the uncertain-commit result as a distinct outcome returned to the caller ("may have been queued; check status before resending").

### F-07 (Medium, IMPL): epoch_id generation and uniqueness scope

**Spec:** section 4 ("unique public provisioning identifier within pair").

The project is two endpoints only, so uniqueness "within pair" is not a defect in the current scope. It would become one as soon as an endpoint held vaults for more than one peer, because the header contains no pair identifier and lookup is by epoch_id alone. Within the current scope the practical reason for a firmer rule is the no-reimport requirement, which can only be enforced if retired epochs are remembered. The spec also does not say how the identifier is produced. Taking it from the physical entropy stream would waste secret material and correlate a public value with the vault; a counter would be unique only per provisioner.

**Proposal (AM-07):** epoch_id is 16 bytes from the operating system's random generator at provisioning time, is never taken from vault entropy, and MUST be unique across every epoch an endpoint has ever imported, including retired ones, whose identifiers are kept as tombstones; import is refused on collision. State that it is a public label with no security role beyond lookup, and that binding it into the authenticated header is what prevents cross-epoch confusion.

### F-08 (Medium, MATH): active secrecy is statistical, not perfect

**Spec:** sections 1, 5.3.

Section 5.3 says the packet content offers perfect secrecy, then several sentences later concedes that confidentiality after a successful forgery is unanalysed. The precise statement is available and should replace both: against a passive adversary secrecy is perfect; against an active adversary it holds up to statistical error Q / 2^128 + 2 delta, because a forged packet that passes the tag check, whether or not it then parses, turns the receiver into a source of information about the pad (SECURITY_ARGUMENT Claim 8). This is a property of the construction and cannot be improved without a different one.

**Proposal (AM-08), held:** replace the section 5.3 wording with the two-part statement and reference Claim 8. The first version of Claim 8 asserted the active bound without a proof that justified it. The proof has since been written out but has not been reviewed. Until it is, the spec should keep its narrower passive-secrecy statement together with the authentication bound (decision D-21).

### F-09 (Medium, IMPL): sender and receiver validation can diverge

**Spec:** section 4 (plaintext frame), section 7.2 step 4.

A frame that authenticates but fails parsing is terminal (REJECTED_AUTHENTICATED_FORMAT). For an honest sender this can only happen if the sender's validator and the receiver's parser disagree, and then the message is lost permanently and silently with the pad spent. The frame rules leave room to disagree:

- "Valid UTF-8" is not defined. Validators differ on surrogate code points, overlong encodings, noncharacters, a leading byte-order mark and embedded NUL.
- Type 2 "opaque data" has no stated consumer.

**Proposal (AM-09):** define text validity as well-formed UTF-8 per RFC 3629 (no surrogates, no overlongs, maximum U+10FFFF), with NUL and all other scalar values permitted and no normalization. (An empty payload is already legal: the spec gives L the range 0..1021.) Require that sender validation and receiver parsing are the same function. Add boundary vectors (L = 0, 1, 1021; a multi-byte character ending at byte 1021; each invalid class). Either define type 2's delivery or remove it from v1.

### F-10 (Medium, IMPL): the formal model omits the transitions most likely to hide bugs

**Spec:** section 9.

The planned model treats commit as atomic and crashes as clearing volatile state. That is a reasonable start, but the following are absent and each corresponds to a finding above:

- A commit whose outcome is unknown to the caller (committed and reported as failed).
- A crash of one sender operation while another is live, and recovery running concurrently with a live operation (only relevant if AM-06 is not adopted; if it is, the model should show the lock is what makes this unreachable).
- Receiver rollback as a negative control. The current-state invariants S4 and S5 can still pass after a rollback, because the inbox and the counters are rolled back together. The control therefore needs ghost histories of acceptance events and of MAC checks that the rollback action does not rewind, with properties stated over them: at most one lifetime acceptance per packet, at most R lifetime checks per slot. These histories are verification instruments, not a proposed anti-rollback mechanism.
- Epoch import and retirement, including retirement at the receiver while the sender is still live.
- The receiver's final-attempt-interrupted rule (section 7.2 step 5).

The model also has no stated link to the code. Without one, a passing model and a passing test suite can describe two different protocols.

**Proposal (AM-12):** add the transitions above. In Phase 3, have the implementation emit a trace of public state transitions and check sampled traces against the TLA+ next-state relation, so the model constrains the code rather than sitting beside it. Checking sampled traces is evidence that the code follows the model; it is not a refinement proof.

### F-11 (Medium, ASSUME): literature anchors do not cover the construction

**Spec:** section 15.

Three sources are listed. None of them covers the Toeplitz construction, the multi-attempt bound, the statistical-distance claim, the entropy conditioning question or the crash-consistency assumptions. The one distributed-systems source is the Fischer-Lynch-Paterson result, which concerns consensus among processes with reliable channels and a crash fault. The spec's own framing in section 1 (the Two Generals problem) and section 8 (common knowledge) points at different results. See section 5 below for the proposed list and what was verified.

**Proposal (AM-11):** replace section 15 with the verified list in section 5 of this document.

### F-12 (Medium, IMPROVE): per-slot Toeplitz seeds roughly double the entropy cost

**Spec:** sections 5.1, 12, 14 (Q4).

Of the 2112 secret bytes per slot, 1072 are the Toeplitz seed. The classical Wegman-Carter arrangement keeps one hash key for many messages and spends only a fresh mask per tag. Here that would mean one seed per direction per epoch and 1040 bytes per slot, cutting secret cost from about 2.07 to about 1.02 bytes per payload byte.

This is listed as an improvement and not adopted, for three reasons: the multi-attempt analysis changes, because rejections now carry information about a key shared across slots; the consequence of any leak of the shared seed is epoch-wide instead of slot-local; and the spec explicitly chose a simple exact bound over compactness. It is the natural first answer to research question Q4 and is arguably a better answer than a polynomial hash, because it keeps the same hash family and the same 2^-128 per-attempt figure.

**Proposal:** record as an open research item (decision D-03). Do not change v1.

### F-13 (Medium, ASSUME): the provisioner is the most trusted component and the least specified

**Spec:** section 6.

The provisioner holds every secret for the epoch. Section 6 specifies the package contents but not the machine (networked or not, what else runs on it), the media, how residue on the provisioner and on temporary media is handled, or how the two copies are confirmed identical. A flipped bit in one copy's seed or mask makes that slot fail authentication forever, which is indistinguishable from an attack. A flipped bit in one copy's pad is worse, and an earlier version of this finding got it wrong: the tag covers the header and ciphertext, not the pad, so the packet still authenticates and the receiver silently accepts different plaintext. A one-byte payload `A` (0x41) arrives as `@` (0x40) if the low bit of that pad byte differs, with type, length and padding all still valid. Copying mistakes therefore do not necessarily fail closed.

The spec is right that a published hash of vault contents is unacceptable. A checksum that stays inside each secret package is a different matter: it reveals nothing to anyone who does not already hold the package.

**Proposal (AM-13):** require private integrity verification of both complete packages against the same original manifest, covering P, S and B and their layout, with the check values kept inside the secret packages and never exported or logged. State that these detect accidental corruption only; they are not authentication and do not detect malicious replacement. Decide whether corruption after import is excluded from the model or detected on read. Add a pad-only corruption test, because a test that corrupts only the tag key misses this case. Define activation across the two stores: the immutable package is persisted and validated before its epoch is activated in the ledger, a partial import stays inactive, and recovery re-validates the binding between ledger and package, since a SQLite transaction cannot atomically install a separate vault file. Require a written provisioning procedure (Phase 5 deliverable) before RESEARCH. For a multi-gigabyte vault, require the provisioning job to checkpoint per chunk and to treat an interrupted run as a discarded epoch, never a resumed one, unless resumption is shown not to duplicate or reorder entropy.

### F-14 (Low, MATH): no lifetime budget for the cumulative bound

**Spec:** section 5.3.

Q / 2^128 grows with every epoch and pair. The spec says to include all of them but sets no ceiling, so the headline figure 2^-104.1 describes one epoch of one pair only.

**Proposal (AM-14):** state a system lifetime attempt budget and the resulting bound (decision D-07). For example a ceiling of 2^48 attempts gives 2^-80.

### F-15 (Low, MATH): used pads are retained

**Spec:** section 6 last paragraph.

Acknowledged in the spec. Recorded here because it is the largest practical difference between this design and what users expect from "one-time pad": theft of either vault at any later date decrypts every recorded message of that epoch. Best-effort overwriting of used slots would narrow the window without supporting any claim.

**Proposal:** keep as documented limitation for v1; list best-effort overwrite as a Phase 6 research item with no claim attached.

### F-16 (Low, IMPL): inbox consumption contract undefined

**Spec:** sections 7.2, 8.

The spec is careful that inbox insertion is at most once and that external effects are not. It does not define how an application reads the inbox: whether rows are marked read, what order they are presented in, and how gaps appear. Slot order within a direction is the sender's allocation order, but a gap may be a lost packet, a packet still in transit, an abandoned slot or a locked slot, and the receiver cannot tell which. Ordering between the two directions is not defined at all, since local timestamps are diagnostic only.

**Proposal (AM-17):** define the read interface as idempotent reads keyed by packet identifier, with a separate advisory "seen" marker; define presentation order within a direction as slot order; state that the receiver never synthesizes a gap's content, never declares a gap permanent and never waits on one (a delayed valid packet may still fill it later), and that cross-direction order is not provided.

### F-17 (Low, IMPL): relay and receiver resource exhaustion

**Spec:** sections 7.2, 8.

Each injected packet that passes the header checks costs the receiver one synchronous commit. An injector can therefore hold the receiver to its disk's commit rate and starve genuine traffic until slots lock. The relay has no stated access control, so a third party can fill or drain queues. Both are availability only and consistent with the threat model, but neither is stated.

**Proposal:** document both. Consider batching several attempt reservations into one commit, which is safe provided no verification happens before the commit that reserves it.

### F-18 (Low, IMPL): wire format details

**Spec:** sections 4, 5.4.

- The magic "EL01" and the version byte both look like version indicators. Both are fixed values and a mismatch in either is rejected, which is sufficient. Say so explicitly, so that neither check is ever relaxed in favor of the other.
- The hand example in 5.4 is correct and does distinguish the two possible Toeplitz orientations, but only in its second row, and it exercises neither byte boundaries nor tag byte order. Full-size vectors from a second implementation are already required; add a mid-size vector (for example n = 24, t = 16) that crosses byte boundaries and can still be checked by hand.
- The Toeplitz seed field and the packet are both 1072 bytes. Harmless, but name the constants distinctly in code.
- State that the relay transport must carry exactly 1072 bytes with no transformation and that length is checked before anything else.

**Confirmed unambiguous:** integer byte order, bit numbering, seed bit indexing, matrix orientation, tag bit order, the range of seed indices used, and that header checks precede key lookup.

### F-19 (Low, IMPL): retry and recovery wording

- Section 8 specifies a "bounded retry policy"; section 9 asserts liveness conditional on eventual delivery of a valid packet. These do not contradict each other: bounded retries limit whether the premise comes true, not whether the implication holds. What is missing is a precise statement of the premise (fair receipt and processing, enough remaining attempts) and a note that once automatic retries stop, only a user-triggered resend can satisfy it. Unbounded retries are not required.
- Section 7.2 step 5 says to lock on recovery if the final attempt was interrupted. The durable state cannot distinguish "interrupted" from "failed and crashed before the lock was written". Both must lock, so the rule is: at recovery, with no live operation owning the slot, a slot whose attempt count equals R and which is not ACCEPTED or REJECTED_AUTHENTICATED_FORMAT is locked. The restriction to recovery matters. During normal operation, OPEN with count R is the legitimate state of the final permitted check while it runs, and locking it then would throw that check away.

### F-20 (Low, IMPROVE): sender state can be one cursor

Allocation is "next unused slot", so FREE and BURNED are fully described by one monotonic integer per direction. A per-slot table of 10^6 rows adds nothing for those two states. A single counter is also what a later hardware monotonic counter would protect.

The two-transaction sender (burn, then seal) wastes a slot on a crash between them. A single transaction covering allocation, construction and outbox insert would waste nothing, but it is weaker: a crash after construction and before commit rolls the slot back to free, and the next allocation constructs a second packet under the same secrets. No ciphertext need have reached the network, but S1 counts seals that were never transmitted, so S1 is violated. (An earlier version of this finding called the two designs equally safe; that is true only of the weaker property that no two ciphertexts are exposed.) Burn-first should be kept, and the spec should record why: with burn-first, the no-reuse property depends only on "the burn commits before the secret is read", and not on every later step being ordered correctly. A bug that emits bytes before the outbox commit would be a durability bug but not a pad-reuse bug.

**Proposal:** the cursor is optional; record the burn-first rationale (decision D-12).

### F-21 (Low, IMPL): Python sqlite3 transaction handling

Python's sqlite3 module by default opens and commits transactions implicitly according to its own rules, which interferes with explicit BEGIN IMMEDIATE and can leave statements outside the intended transaction. The implementation must put the connection in a mode where the module issues no implicit transaction statements and every BEGIN IMMEDIATE and COMMIT is written out, and a test must prove that a second connection cannot allocate while the first holds the write lock. Recorded now so it becomes a Phase 3 test and not a discovery.

### F-22 (Info): what was confirmed

- The one-time pad secrecy claim, the Toeplitz uniformity argument, strong universality with the mask, the single-attempt 2^-128 figure, the adaptive multi-attempt union bound, and the arithmetic (Q <= 16 N, 2^-104.1, 4.224 GB, 2.07 bytes per byte) are correct. Proofs are in SECURITY_ARGUMENT.md.
- The statistical distance statement in section 2 is correct as far as it goes.
- The rule against publishing hashes of vault contents is correct and correctly reasoned.
- **Consensus independence.** The claim that key-use safety needs no agreement about remote delivery holds. The reason is structural: after provisioning, the two endpoints share no mutable state. Each safety property (S1 to S9) is a statement about one endpoint's local ledger together with the immutable vault, and no network event is an input to sender allocation (S8). There is nothing for the endpoints to agree on, so no agreement protocol is needed. The claim holds under these conditions, which the spec should state next to it: (1) exactly one sending instance per direction, which is a local mutual-exclusion and no-clone assumption; (2) local durable storage; (3) agreement did take place once, offline, at provisioning, over a trusted channel: it was moved, not removed; (4) everything beyond safety (knowing a message arrived, knowing the peer retired an epoch, knowing a slot is locked) still needs communication and is correctly disclaimed. The spec's statement that it does not solve the Two Generals problem is accurate.

## 4. Proposed specification amendments

**Disposition (2026-12-01):** after the owner's rulings, all rows below are applied in SPECIFICATION.md v0.2-draft except AM-08 (held, D-21) and AM-10 (optional, not ruled on). SPECIFICATION.md section 16 lists where each one landed.

(Historical, superseded by the disposition above: when this table was first written it was headed "For review. None has been applied to SPECIFICATION.md.") Amendments AM-19 to AM-30, raised by the third review, are in THIRD_REVIEW.md section 3.

| ID | Section | Change | From |
|---|---|---|---|
| AM-01 | 2, 6 | RESEARCH requires a specified source model, an information-theoretic extractor and a stated vault-wide delta; uniformity may not rest on computational indistinguishability, a heuristic or a conditioner label (seeded universal hashing stays allowed); test suites are rejection filters only | F-01 |
| AM-02 | 2, 5.2 | Split timing into network schedule (in scope) and verification timing (unmitigated limitation); constant-time comparison is MUST; receiver sends no response | F-02 |
| AM-03 | 7, 7.3, 11 | Two crash tiers; name the journal mode and synchronous setting as a pair (see 5.3); fault-injecting storage tests aimed at loss of the burn commit; VM hard-stop tests as partial evidence; synchronous-off negative controls; startup configuration check | F-03 |
| AM-04 | 7.3, 9, 11 | State receiver rollback consequences; receiver-rollback negative control over rollback-proof ghost histories; installation binding (catches cross-installation copies only), exclusive lock, network filesystem refusal as accident tripwires | F-04 |
| AM-05 | 5.3, 7.2 | R is a recorded tunable, provisionally 8, to be measured against 256; lock events surfaced to the local user | F-05 |
| AM-06 | 7.1 | Single live process per ledger by exclusive lock; seal precondition with per-start owner token; defined uncertain-commit outcome | F-06 |
| AM-07 | 4, 6 | epoch_id from OS randomness, never vault entropy, unique across all epochs an endpoint has imported | F-07 |
| AM-08 | 5.3 | Held pending review of Claim 8: replace "perfect secrecy" with the passive and active statements | F-08 |
| AM-09 | 4 | Define UTF-8 validity, shared validator, boundary vectors; define or remove type 2 | F-09 |
| AM-10 | 7.2 | Optional: alarm on differing bytes for an accepted slot, with no verification | F-04 |
| AM-11 | 15 | Replace the literature list | F-11 |
| AM-12 | 9 | Add uncertain commit, receiver rollback with ghost histories of acceptances and MAC checks, epoch lifecycle and final-attempt transitions; trace checking against the model in Phase 3 | F-10 |
| AM-13 | 6 | Private integrity check of both packages over P, S and B; activation order across vault and ledger; written provisioning procedure; checkpointed, non-resumable-by-default provisioning | F-13 |
| AM-14 | 5.3 | Lifetime attempt budget and resulting bound | F-14 |
| AM-15 | 4, 5.4 | Magic and version both checked as fixed values; mid-size hand-checkable vector; exact-length transport rule | F-18 |
| AM-16 | 7.2, 8, 9 | State the liveness premise precisely; state the recovery-only lock rule in terms of durable state | F-19 |
| AM-17 | 7.2, 8 | Define the inbox read contract and ordering | F-16 |
| AM-18 | 7, 7.1 | Optional monotonic cursor; record the burn-first rationale, including why a single transaction violates S1 | F-20 |

## 5. Literature verification

Checked on 2026-12-01 against publisher DOI records (Crossref), author-hosted copies, arXiv, NIST, sqlite.org and docs.python.org. Several publisher sites refused automated access, so the level of verification differs by source and is stated for each. "Text read" means the claim was confirmed in the source itself. "Record only" means the bibliographic data was confirmed but the claim attributed to the source rests on secondary sources or on this reviewer's recollection, and should be checked by a person with access before it is relied on.

### 5.1 Sources in the specification

| Source | Bibliographic check | Claim check |
|---|---|---|
| Shannon, "Communication Theory of Secrecy Systems", Bell System Technical Journal 28(4), 656-715, 1949 | Confirmed; the URL in the spec resolves | Text read. Shannon states the requirement as the number of keys being at least the number of messages. The entropy form (key entropy at least message entropy) is the standard corollary, not his wording. |
| Wegman and Carter, "New hash functions and their use in authentication and set equality", JCSS 22(3), 265-279, 1981, DOI 10.1016/0022-0000(81)90033-7 | Confirmed | Record only. That the scheme reuses one hash function and masks each tag with fresh pad bits is confirmed through later papers that describe it (Krawczyk, Portmann), not from the paper itself. |
| Fischer, Lynch and Paterson, "Impossibility of distributed consensus with one faulty process", JACM 32(2), 374-382, 1985, DOI 10.1145/3149.214121 | Confirmed | Text read. The paper assumes a reliable message system ("delivers all messages correctly and exactly once"), deterministic processes and one crash fault. It is therefore not the result about unreliable channels that sections 1 and 8 of the spec lean on. |

### 5.2 Sources proposed for addition

| Supports | Source | Bibliographic check | Claim check |
|---|---|---|---|
| Toeplitz hashing, Claim 2 | Krawczyk, "LFSR-based Hashing and Authentication", CRYPTO 1994, LNCS 839, 129-139 | Confirmed | Text read. Defines epsilon-balanced hashing and one-time-pad-secure authentication; states that a Toeplitz matrix built from fully random bits has the same collision figure as a fully random matrix, 2^-t for t output bits. This is the right primary citation for the construction. The LFSR-generated variant in the same paper uses fewer random bits and has a weaker, length-dependent figure; the spec does not use it and the two should not be confused. |
| Toeplitz hashing | Mansour, Nisan and Tiwari, "The computational complexity of universal hashing", Theoretical Computer Science 107(1), 121-133, 1993, DOI 10.1016/0304-3975(93)90257-T | Confirmed | Not confirmed. Krawczyk cites it for Toeplitz universality, but the text could not be read. Cite Krawczyk for the property. |
| Universal hashing | Carter and Wegman, "Universal classes of hash functions", JCSS 18(2), 143-154, 1979, DOI 10.1016/0022-0000(79)90044-8 | Confirmed | Record only |
| Strong universality and authentication codes, Claim 3 | Stinson, "Universal hashing and authentication codes", Designs, Codes and Cryptography 4, 369-380, 1994 | Confirmed. A CRYPTO 1991 paper has the same title and is a different publication | Definitions confirmed in the 1991 version only |
| Lower bounds on deception probability | Gilbert, MacWilliams and Sloane, "Codes which detect deception", Bell System Technical Journal 53(3), 405-424, 1974, DOI 10.1002/j.1538-7305.1974.tb02751.x | Confirmed | Record only |
| Multi-attempt bound; recycled hash key (F-12) | Bernstein, "Stronger security bounds for Wegman-Carter-Shoup authenticators", EUROCRYPT 2005, LNCS 3494, 164-180 | Confirmed | Text read (author's preprint, Theorem 5.2): with independent uniform pads, a reused hash key and D forgery attempts, success probability is at most D times epsilon, where epsilon bounds the differential probability of the hash. Conditions: pads independent of the hash key and never reused. |
| Recycled hash key (F-12) | Portmann, "Key recycling in authentication", IEEE Transactions on Information Theory 60(7), 4383-4396, 2014, arXiv:1202.1229 | Confirmed | Text read. Supports recycling at a cost of epsilon per round in a composable framework. It also says the original recycling argument was incomplete and that accept/reject feedback leaks information about the hash key. This is why F-12 is an open research item and not a recommended change. |
| Two Generals framing | Akkoyunlu, Ekanadham and Huber, "Some constraints and tradeoffs in the design of network communications", SOSP 1975, 67-74, DOI 10.1145/800213.806523 | Confirmed | Record only |
| Two Generals framing | Gray, "Notes on Data Base Operating Systems", LNCS 60, 393-481, 1978, DOI 10.1007/3-540-08755-9_9 | Confirmed | Record only |
| Common knowledge (spec section 8) | Halpern and Moses, "Knowledge and common knowledge in a distributed environment", JACM 37(3), 549-587, 1990, DOI 10.1145/79147.79161 | Confirmed | Text read. With unguaranteed communication, nothing becomes common knowledge that was not already common knowledge without communication. The spec's sentence "even authenticated receipt does not create common knowledge" is consistent with this. |
| Limits of deterministic extraction (F-01) | Santha and Vazirani, "Generating quasi-random sequences from semi-random sources", JCSS 33(1), 75-87, 1986, DOI 10.1016/0022-0000(86)90044-9 | Confirmed | Partly. The conference version states that no algorithm extracts perfectly unbiased bits from such a source. The stronger statement often attributed to it (not even one nearly unbiased bit) was not confirmed in the text. F-01 does not depend on the stronger form. |
| Seeded extraction and its entropy loss (F-01) | Impagliazzo, Levin and Luby, "Pseudo-random generation from one-way functions", STOC 1989, 12-24, DOI 10.1145/73007.73009; Bennett, Brassard, Crepeau and Maurer, "Generalized privacy amplification", IEEE Transactions on Information Theory 41(6), 1915-1923, 1995, DOI 10.1109/18.476316 | Confirmed | Via a later paper that restates the lemma: a universal hash with an independent uniform seed yields about k - 2 log2(1/epsilon) bits within epsilon of uniform from a source with min-entropy k. |
| Entropy source practice (F-01) | NIST SP 800-90B, "Recommendation for the Entropy Sources Used for Random Bit Generation", January 2018 | Confirmed | Text read. The vetted conditioning components (section 3.1.5.1.1) are all computational primitives. The document treats entropy figures as estimates subject to validation. It contains no sentence saying estimates are "not proof"; that characterization is this review's. |
| Durability (F-03) | SQLite documentation, sqlite.org | n/a | Text read. See 5.3; it changes F-03. |
| Durability (F-03) | Pillai et al., "All File Systems Are Not Created Equal", OSDI 2014, 433-448; Rebello et al., "Can Applications Recover from fsync Failures?", USENIX ATC 2020, 753-767; Zheng et al., "Understanding the Robustness of SSDs under Power Fault", FAST 2013, 271-284 | Confirmed | Existence and scope confirmed; the first two include SQLite-specific results. Details not transcribed here. |
| Trace checking against a model (F-10) | Cirstea, Kuppe, Loillier and Merz, "Validating Traces of Distributed Programs Against TLA+ Specifications", SEFM 2024, LNCS, 126-143, DOI 10.1007/978-3-031-77382-2_8 | Confirmed | Existence confirmed |

### 5.3 What the SQLite documentation changes

The spec requires `synchronous=FULL` and does not name a journal mode. According to sqlite.org as read on 2026-12-01:

- In WAL mode, FULL gives durable commits.
- In WAL mode, NORMAL allows a committed transaction to roll back after power loss, without corruption. For this protocol that is a pad-reuse path.
- In rollback-journal mode, FULL is described as possibly not durable, and the EXTRA setting is what closes the gap.
- WAL does not work on network filesystems, and SQLite assumes the operating system and disk behave as advertised.

So "synchronous=FULL" alone does not pin down a durable configuration. AM-03 should name the pair explicitly (WAL with FULL, or rollback journal with EXTRA), and the startup check should verify both settings. This strengthens F-03.

Python: the `autocommit` connection attribute was added in 3.12, and the default remains the legacy implicit-transaction behavior, which is the hazard in F-21.

### 5.4 Claims in this review that rest on no verified source

- That a matching-prefix timing leak invalidates the multi-attempt bound (F-02) is this reviewer's reasoning.
- The proofs in SECURITY_ARGUMENT.md are this reviewer's own and were not compared line by line with a published proof.
- The behavior of process-kill tests with respect to operating system write-back (F-03) is standard operating system behavior and was not separately sourced.

## 6. Decisions raised by this review (all ruled 2026-12-01)

Historical. This section was headed "Unresolved decisions". The owner ruled on every row on 2026-12-01, as recommended; the rulings are in DECISION_LOG.md. The decisions open as of 2026-12-04 are D-22 to D-25 (THIRD_REVIEW.md section 8).

| ID | Question | Reviewer recommendation |
|---|---|---|
| D-05 | Value of R | Keep 8 as provisional; measure 8 against 256 in Phase 4. (Revised: first recommendation was to raise it to 256.) |
| D-07 | Lifetime attempt budget | Define the accounting domain first; a 2^48 ceiling would give 2^-80 |
| D-21 | Adopt the active-secrecy statement (AM-08)? | Not until the Claim 8 proof is reviewed |
| D-13 | Is receiver verification timing in or out of scope? | Out of scope for TEST and RESEARCH, stated as a limitation |
| D-14 | Is power loss a supported crash? | Yes, as a second tier with partial evidence |
| D-15 | Entropy conditioning for RESEARCH | Defer the design to Phase 5; adopt AM-01 now so the claim is blocked until then |
| D-03 | Recycle the Toeplitz seed across slots? | Not in v1; open research item |
| D-16 | Define or remove frame type 2 | Remove from v1; a scope choice, not a security blocker |
| D-20 | Does this review satisfy the Phase 0 exit condition? | No; see below |

## 7. Phase 0 gate assessment

Historical: this is the assessment as of the first review, before the owner's rulings and before v0.2. Items 1 to 3 below and the "suggested path" have since been carried out. The assessment that Phase 0 is not passed still stands, for reasons 4 and 5. The current gate assessment is THIRD_REVIEW.md section 5.

**Exit condition (spec section 13):** independent review of construction, attack bound, assumptions and wire layout.

| Area | Result |
|---|---|
| Construction | Sound. No mathematical error found in the pad, the Toeplitz family, or the masking. |
| Attack bound | Correct as arithmetic and as a proof, conditional on one-bit feedback (F-02), durable attempt caps (F-04) and ideal entropy (F-01). Needs a lifetime budget (F-14) and the active-secrecy wording (F-08). |
| Assumptions | Not ready. Four High findings are each an assumption that is unstated, contradictory, or untestable with the planned evidence. |
| Wire layout | Unambiguous at the bit level. Open items are epoch_id scope (F-07), frame validation (F-09) and minor details (F-18). |

**Assessment: Phase 0 is not yet passed.** The reasons are procedural, not a broken design:

1. The High findings F-01 to F-04 need a decision each. None needs a design change. Specification text can close them only in the sense of stating the requirement. Four statuses should be tracked separately: requirement specified, test implemented, evidence collected, assumption remains. Durability evidence and a physical entropy procedure come in later phases, and timing and rollback stay assumptions throughout.
2. Decision D-14 fixes the crash and rollback actions of the Phase 1 model, and the model's assumptions, transition semantics and failure oracles need to be agreed before modelling starts. The final value of R does not: the model is parameterized over small R.
3. The amendments are proposals. Phase 0 delivers a specification, and the specification has not yet been revised.
4. Neither this review nor the second review (SECOND_REVIEW.md) is independent human cryptographic review; both are AI passes (D-20).
5. The second review found errors in this one (section 8). The corrections are applied here but have not themselves been re-reviewed.

**Suggested path to exit:** the owner rules on the decisions in section 6; the accepted amendments are applied to produce SPECIFICATION.md v0.2; the owner decides whether v0.2 goes to an outside reviewer before Phase 1 or whether Phase 1 (which is modelling only and handles no secrets) may start in parallel with that review.

Nothing found in this review justifies starting implementation of the messaging application, and none has been started.

## 8. Revisions after the second review

SECOND_REVIEW.md (2026-12-01) reviewed the first version of these documents at commit 10bb235. Its eleven items were checked one by one and all were accepted, two with a qualification. The original text is in git history at that commit.

| Item | What was wrong or missing in the first version | Where corrected |
|---|---|---|
| SR-01 | The plan's blanket rule that bad input writes no row contradicted the receiver, which must durably consume an attempt on a bad tag | IMPLEMENTATION_PLAN working rules |
| SR-02 | F-13 said a flipped bit in a vault copy fails authentication. False for the pad: the packet authenticates and decrypts to different plaintext | F-13, AM-13; SECURITY_ARGUMENT assumption A8; THREAT_MODEL 3.3 |
| SR-03 | The receiver-rollback negative control named current-state invariants that still pass after a rollback | F-04, F-10, AM-12; IMPLEMENTATION_PLAN Phase 1 |
| SR-04 | A single-transaction sender was called equally safe (it violates S1); two live senders on one serialized ledger were listed as a failing control (they do not violate S1) | F-20, AM-18; DECISION_LOG D-12; IMPLEMENTATION_PLAN Phase 1 |
| SR-05 | The pad-reuse example lost the seal commit, which does not free the slot; VM hard-stop evidence and its negative control were stated too firmly | F-03, AM-03; THREAT_MODEL 6; DECISION_LOG D-14; IMPLEMENTATION_PLAN Phase 4 |
| SR-06 | Claim 8 asserted a single-epsilon active-secrecy bound with a proof that only supported twice that; the bad event and the leakage assumptions were loosely defined | SECURITY_ARGUMENT Claims 6 and 8; F-08; AM-08 held; DECISION_LOG D-21 |
| SR-07 | The ban on "hash-based" conditioning also banned the universal-hash extractor the same finding recommended | F-01, AM-01 |
| SR-08 | The R = 256 recommendation counted attacker bytes and ignored unmeasured receiver work | F-05, AM-05; DECISION_LOG D-05 |
| SR-09 | The installation identifier was said to refuse a copied ledger directory; it only catches copies to another installation | F-04; IMPLEMENTATION_PLAN Phase 3 |
| SR-10 | "Count equals R means locked" would discard the final permitted check if applied outside recovery; bounded retry was wrongly called a contradiction of liveness | F-19, AM-16 |
| SR-11 | L = 0 was already permitted; multi-peer lookup is outside current scope; both wire constants are simply checked; gaps may be filled late | F-07, F-09, F-16, F-18 |

**Qualifications.** On SR-06, the single-epsilon bound is believed correct, and the coupling argument the second review sketched is now written out in Claim 8, but it is unreviewed and AM-08 stays held. On SR-08, per-packet receiver cost does not depend on R; a larger R trades more work an injector can force against earlier permanent loss of the slot, and that trade is what Phase 4 should measure.

**Second review's check script.** `docs/review_checks.ps1` enumerates the n = 3, t = 2 Toeplitz case, demonstrates the pad-only corruption example and recomputes the arithmetic. It was read for this revision and its indexing matches the spec. It was not run as part of this revision.
