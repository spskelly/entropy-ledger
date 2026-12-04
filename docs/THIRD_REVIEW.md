# Entropy Ledger: response to the third review

**Date:** 2026-12-04 | **Reviewed commit:** `303cd09` (SPECIFICATION.md v0.2-draft and supporting documents) | **Status:** Phase 0. Review response only. No phase started, no claim promoted, AM-08 still unadopted.

## 1. What this document is, and its limits

A third independent review of commit `303cd09` raised twelve findings, TR-01 to TR-12. This document records each finding, an independent evaluation of it against the text in the repository, and a disposition. It then gives a proposed amendment table, a Phase 1 entry-gate assessment and a verification plan.

Limits the reader should know before relying on it:

- **The findings arrived as one-line summaries.** The reviewer's full reasoning and evidence were not supplied. Each evaluation below was made by reading the reviewed documents and working out whether the stated problem exists, where, and how serious it is. Where the reviewer had a specific passage in mind that I did not find, the disposition may be narrower than the reviewer intended. This matters most for TR-12, whose summary names no statements; the list under TR-12 is my own sweep.
- **A related report exists but is untracked.** `docs/SECOND_REVIEW_FOLLOWUP.md` (findings RF-01 to RF-06, also against `303cd09`) is in the working tree and was not written by this session. Several of its findings overlap the TR list and it gives line-level evidence, which I checked and cite. It is not committed here; whether to commit it is the owner's call.
- **Everything here was done by hand by an AI reviewer.** Nothing was executed. No formal model, application code or test exists. The revised proof of Claim 8 is new and unreviewed.
- **Facts recalled, not re-verified.** Statements about SQLite connection behavior (TR-07) and about randomness extractors (TR-08) come from the reviewer's memory of standard material. They were not re-read in the sources during this pass and are marked where they appear.

Disposition words: **Agree** (the problem exists as stated), **Agree with qualification** (it exists, but narrower or differently placed than the summary suggests), **Disagree** (it does not exist or the proposed change would be wrong). No finding was rejected outright; the qualifications are collected in section 7.

## 2. Findings and dispositions

### TR-01: Claim 8 needs a stopped-experiment coupling

**Finding.** Refine Claim 8 with a coupling that stops at the bad event, handling verification before the sender constructs the genuine packet, deferred sampling of pads, adaptive plaintext selection, and continuation after the first MAC-valid forgery.

**Evaluation.** The current proof (SECURITY_ARGUMENT.md Claim 8) defines each slot's pad as `P_b = M_b + C`, where `M_b` is the frame supplied when that slot is sent. Three gaps follow from that one definition:

1. *Pads of slots that are never sent, or not yet sent.* The threat model allows injection into unused slots (THREAT_MODEL 3.1). If an injected packet passes the tag check on such a slot, the receiver decrypts with a pad the construction never defined. Step 1 of the proof ("each world is an honest run") is therefore not established for complete runs.
2. *After the bad event.* The proof says the worlds agree until F and stops. To conclude anything about the statistical distance of the full views, each world must still be a correctly distributed complete run after F. The proof does not say how the runs continue.
3. *Order of checks and sends.* The induction in step 2 is written as if the genuine packet exists whenever a check happens. A check that happens before the send is harmless to the argument (it reads only the seed and mask), but the proof does not say so.

Adaptive plaintext selection is handled in the current proof in outline (the frames are a function of the earlier view, which is identical in both worlds), but it leans on Claim 6 covering adaptive plaintexts, and Claim 5's proof has its own defect (TR-02).

None of this is a counterexample to the bound. All three gaps close with a standard device: sample each pad at the moment it is first read, run the two worlds on shared randomness only up to the bad event, and let each world finish on its own afterwards.

**Disposition: Agree.** The proof can be repaired without changing the statement or the bound. The revised proof is in SECURITY_ARGUMENT.md (proposed revision commit) and summarized in section 4. AM-08 stays unadopted.

### TR-02: one definition of the bad event, used everywhere

**Finding.** Define the cryptographic bad event consistently across Claims 4 to 8, the specification and the threat model. Count every MAC-valid non-genuine packet, including authenticated format rejection. Preserve genuine packet processing in the counterfactual rejection experiment.

**Evaluation.** Checked each place the event is described:

| Place | Current wording | Problem |
|---|---|---|
| Claim 4 | "getting a packet accepted that the sender did not produce" | "Accepted" suggests the inbox. A forged packet that passes the tag check and then fails parsing is not "accepted" in that sense, yet the receiver has decrypted it and gone terminal on it |
| Claim 5 | "at least one forgery accepted"; forced experiment answers every adversarial attempt "reject" | Same wording issue. And the forced experiment is wrong for replays: a relay that resubmits the genuine packet makes "would have verified" certain, so the stated per-attempt bound of 2^-128 is false for that attempt, and forcing a reject leaves the slot in a different state from the real run |
| Claim 6 | "any forgery is ever accepted"; Q "counts every adversarial verification attempt" | Inherits both |
| Claim 8 | F at the tag check, includes format rejection | Correct, but it then cites Claim 6, which bounds a differently worded event |
| SPECIFICATION 5.3 | "passing verification", "successful forgery" | Undefined; readable either way |
| THREAT_MODEL G3 | "any packet not produced by the peer is ever accepted" | Inbox wording |

The replay defect in Claim 5 is a real error in the written proof (it is also RF-01 in the follow-up report). It does not make the bound false: the theorem is about non-genuine packets, and the proof simply failed to separate them from replays.

One qualification on "count every MAC-valid non-genuine packet". The bounds are on the probability that the event happens at least once, so nothing is counted after it happens. What must be counted, and capped by R, is every MAC check made on a non-genuine packet, pass or fail. The definition proposed below does that.

**Disposition: Agree with qualification** (the event is "at least one", the count is of checks). Proposed definitions, used in every claim:

- **Genuine packet** for a slot at a given moment: the exact 1,072 bytes committed to the sender's outbox for that slot, if that commit has happened by then. Before the commit there is no genuine packet for the slot.
- **MAC check:** one evaluation of the tag comparison at the receiver, made after a durable attempt reservation. A submission discarded before that point (bad structure, terminal slot, exhausted slot) is not a check, and its outcome depends only on public state.
- **Non-genuine check:** a MAC check on a packet that is not the genuine packet for its slot at that moment.
- **Bad event F:** some non-genuine check passes. What the receiver does next (inbox insertion, or REJECTED_AUTHENTICATED_FORMAT) does not matter to F.
- **Q:** the largest possible number of non-genuine checks in the accounting domain. Because every check consumes an attempt, Q is at most R times the number of receive slots.
- **Counterfactual experiment:** identical to the real one, except that every non-genuine check is answered "fail". Genuine packets are processed exactly as in the real system, including the transition to ACCEPTED.

Because "a non-genuine packet reaches the inbox" is a sub-event of F, every bound on F is also a bound on forged acceptance. No number changes.

### TR-03: Tier 2 persistence evidence covers the sender only

**Finding.** Extend Tier 2 evidence to receiver attempt reservations, inbox acceptance, epoch retirement and tombstones, with fault-injection tests and meaningful negative controls.

**Evaluation.** SPECIFICATION 7.3 says "The failure these tests aim at is loss of a committed burn". Rows R11 and R12 have that single acceptance condition. A fault-injection run at a receiver boundary can therefore pass while silently losing a committed attempt reservation. The four transactions differ in what their loss costs:

| Committed transaction | If lost after being acknowledged | Which property |
|---|---|---|
| Sender burn | Slot reused: pad reuse | A3, S1 (already covered) |
| Receiver attempt reservation | Adversary gets the attempt back; more than R checks on a slot | A4, the numeric bound |
| Inbox insert plus terminal state | Slot returns to OPEN; a replayed genuine packet is accepted a second time after the application may already have consumed the first | G5, S9, lifetime acceptance |
| Epoch retirement | A retired epoch becomes active again | Irreversibility of retirement |
| Tombstone | A previously imported epoch_id can be imported again, which resets that epoch's ledger state | A3 and A4 through re-import |

The first two are security properties of the cryptographic argument. The third is the at-most-once property. The last two are lifecycle properties, and their tests cannot be written precisely until retirement itself is defined (TR-09).

"Meaningful negative control" has a concrete meaning here: with synchronous commits disabled, the fault layer must be shown to lose that specific transaction, and the consequence must be demonstrated against a record the fault does not rewind (the same idea as the ghost histories in the model). A control that is never shown to fail proves only that the test ran.

**Disposition: Agree with qualification.** The receiver reservation and inbox cases are added without condition. The retirement and tombstone cases are added but depend on the TR-09 ruling. All of this is Phase 4 evidence; it does not gate Phase 1, but the specification text should change now so that the requirement exists before the harness is designed.

### TR-04: liveness premise ignores exhaustion by crashes

**Finding.** Conditional liveness must account for interrupted processing and attempt exhaustion caused by crashes, not only hostile injection.

**Evaluation.** SPECIFICATION section 9: "Under fair scheduling, remaining attempts, non-retired epoch and eventual delivery of a valid packet without hostile exhaustion, it eventually reaches inbox." Section 7.2 step 5 says an attempt reserved and then interrupted is lost, and at recovery a slot with count R that is not terminal becomes LOCKED. So this run has no adversary and violates the stated property: the genuine packet is delivered, the receiver reserves an attempt, crashes before the inbox commit, and this repeats R times. The slot locks and the packet never reaches the inbox. At R = 1, which is one of the two values the model is to be checked at, a single crash is enough.

"Remaining attempts" in the premise does not save the property, because attempts remain at the start of each delivery and are consumed by the crash. "Eventual delivery" is also too weak: one delivery that is interrupted is a delivery.

**Disposition: Agree.** Proposed premise: for a sealed slot in an epoch that is active at the receiver, if scheduling is fair, the genuine packet keeps being delivered while the slot is OPEN, and the attempts consumed on the slot by every cause (failed checks on injected packets and checks interrupted by a crash or error) are fewer than R at some delivery whose processing then runs from reservation to inbox commit without interruption, then the packet reaches the inbox. The model states this with a bound on crashes during receive processing, and adds a negative control: with that bound removed, the liveness property must fail with the R-crash counterexample.

### TR-05: negative-control oracles are imprecise

**Finding.** Tighten formal negative-control oracles. Distinguish lifetime history violations from current-state invariants and account for redundant protections such as unique constraints.

**Evaluation.** Four concrete problems, each checked in the text:

1. *S5 mixes three kinds of property.* "Attempt counters monotonic and bounded by R; MAC check implies prior durable reservation" contains a state invariant (count between 0 and R), a step property (the count never decreases from one state to the next) and a history property (every check was preceded by a reservation). Section 9 then says S5 is "expected to keep passing" under receiver rollback. The step property fails at the rollback step itself: 0, reserve, 1, restore, 0. Only the state invariant keeps passing.
2. *A model checker stops at the first violation.* In the rollback control, the monotonicity violation appears first and is uninformative (a rollback is by definition a decrease). The evidence wanted is the later repeat: a second acceptance, a check beyond R. Those must be checked in runs where monotonicity is not among the checked properties.
3. *Redundant protections hide mutations.* "Receiver deduplication removed, expected violation S4" is not well defined. Two independent mechanisms prevent a duplicate inbox row: the terminal-state discard and the unique constraint on the inbox. Remove only the first and the second still holds, so S4 passes. If the model represents the inbox as a set, a duplicate cannot even be expressed. The same applies at the sender: "non-atomic allocation" does not produce reuse if the burn write is conditional on the slot still being free.
4. *"S1 or S2" is not an oracle.* "Allocation after send" names two different mutations with two different violated properties.

The follow-up report adds a fifth, which I confirmed: IMPLEMENTATION_PLAN Phase 1 item 2 asserts "at most one distinct wire value per slot ever on the network". A permitted adversary can inject a second value, so this fails with correct endpoints. That one is corrected in the plan in the proposed revision commit, since it is false independent of any ruling.

**Disposition: Agree.** Proposed structure for section 9:

- Three named classes: **state invariants** (over current durable state), **step properties** (over one endpoint transition), **history properties** (over ghost records that no rollback rewinds).
- S5 split: S5a, count between 0 and R (state); S5b, count never decreases under endpoint actions (step); S5c, lifetime MAC checks never exceed lifetime committed reservations on a slot (history).
- History properties named: H1, at most one committed acceptance per packet; H2, at most R MAC checks per slot; H3, no MAC check on a slot after it became terminal. The duplicate "attempt counters never decrease" in the history list is removed in favor of S5b.
- Each negative control names one mutation, lists every protection it removes, and names exactly which properties must fail and which must keep passing:

| Control | Mutation | Must fail | Must keep passing |
|---|---|---|---|
| Sender rollback | restore earlier sender durable state | S1 | S2 |
| Receiver rollback | restore earlier receiver durable state | H1, H2, each in its own run without S5b | S4, S5a |
| Terminal discard removed, inbox uniqueness kept | receiver verifies on terminal slots | H3 | S4, H1 (uniqueness still protects) |
| Terminal discard and inbox uniqueness both removed | as above, and inbox is a bag | S4, H1 | S5a |
| Inbox uniqueness removed alone | none effective | nothing: recorded as a redundancy check, not a control | all |
| Emit before outbox commit | transmit, then commit | S2 | S1 |
| Construct before burn commit | read secrets, then burn | S1 | S2 |
| Verification before reservation | check, then reserve | S5c | S5a |
| Non-atomic allocation, conditional write also removed | read cursor and write cursor in separate steps, unconditional write | S1 | S2 |
| Cloned sender ledger | two instances, own copies | S1 | per-instance S3 |
| Single-transaction sender | construct before any commit, crash | S1 | S2 |
| Lost committed burn | durability failure at sender | S1 | S2 |
| Lost committed reservation | durability failure at receiver | H2 | S5a |
| Unbounded receive crashes | remove the crash bound | conditional liveness (TR-04) | all safety properties |

### TR-06: who may construct, once

**Finding.** Specify operation-level ownership and one-shot construction authority, distinguishing it from process-instance ownership and from permission to seal existing ciphertext.

**Evaluation.** SPECIFICATION 7.1 step 3 says "Only the live allocating operation may use this slot exactly once to construct a packet." Step 4's enforceable precondition is weaker: the slot "was burned by this process instance, identified by a random token chosen at process start". Every operation in a process shares that token. As written, nothing mechanical prevents, inside one process:

- a second operation (another caller, a retry wrapper, an error handler) constructing for a slot the first operation burned;
- the allocating operation constructing twice, for example retrying after a failed or uncertain seal with a modified frame.

Either produces two different packets under one slot's secrets, which is the failure A3 exists to exclude. The security-relevant act is construction, meaning the read of P, S and B that yields a tag. Sealing stores bytes that already exist and reads no secret. The specification currently guards the seal and only describes the construction.

A related imprecision: S1 is stated over "original seal" events, but DECISION_LOG D-12 argues the single-transaction design violates S1 because of a construction that was never sealed. The property everyone means is over constructions.

**Disposition: Agree.** Proposed: the burn commit hands the allocating operation a construction authority for that slot, held only in memory, never persisted, logged or passed on. It is consumed before the first secret byte of the slot is read and can never be renewed, by that operation, by a retry of the same call, or by recovery. Three things are then distinct: process-instance ownership (the start token: which process may write the seal), construction authority (which operation may read the slot's secrets, once), and seal permission (storing the bytes that one construction produced; needs BURNED, the token, and no secret). S1 is restated over construction events. The mechanism is a design choice for the owner: DECISION_LOG D-22.

### TR-07: durability settings are per connection

**Finding.** Require durability configuration and validation on every write-capable SQLite connection, or mandate a single write-capable connection.

**Evaluation.** SPECIFICATION section 7: "The endpoint MUST check both settings at startup and refuse to run otherwise." From memory of SQLite's behavior, not re-read at sqlite.org in this pass: the `synchronous` setting belongs to a connection and is not stored in the database file, whereas WAL journal mode is stored in the file. If that is right, a check made once at startup on one connection says nothing about a second connection opened later with default settings, and the specification itself contemplates a second connection (row R15). A commit made through such a connection could be acknowledged without the required flush, which is exactly the lost-commit failure of TR-03.

The recalled fact is cheap to confirm mechanically, and the test that confirms it is the same test the requirement needs: open a second connection, read back both settings.

**Disposition: Agree with qualification.** I recommend the stricter of the two options rather than leaving it as either-or: one write-capable connection per process in v1, created by a single factory that sets and reads back both settings and refuses otherwise; any other connection is opened read-only. This matches decisions already made (one live process, one receiver worker, serialized allocation) and leaves one place to verify. Owner decision D-23.

### TR-08: how delta composes across the vault

**Finding.** Clarify full-vault statistical-distance composition and the treatment of correlated entropy-source blocks and extractor-seed reuse.

**Evaluation.** Three places are loose:

1. SECURITY_ARGUMENT Claim 7 says "every probability bound above increases by at most delta". True, provided delta is one number for the joint distribution of everything in the claim's accounting domain and is added once per experiment. The text does not say "once", and a reader could add it per slot or per claim.
2. The definition of delta says "given everything the adversary knows", which gestures at conditioning without defining it. The clean definition compares two joint distributions: (real vault, side information) against (uniform vault independent of the same side information).
3. SPECIFICATION section 2 requires "the resulting delta for the whole vault, summed over all extracted blocks". Summing per-block extractor errors is not valid in general. Why: the extractor's guarantee for a block is a statement about that block alone. If two raw blocks are correlated, the outputs can be correlated even when each looks fine by itself. The extreme case makes it concrete: if the source emits the same raw block twice and the extractor seed is reused, the two outputs are identical, which for this protocol means two slots share a pad.

The conditions under which a sum is valid, recalled from standard results and not re-verified in sources this pass:

- *Independent vaults* (independent sources and independent seeds): distances add, because the distance between product distributions is at most the sum of the component distances.
- *Many blocks from one source, one seed reused:* the per-block errors add if each block's min-entropy bound holds conditional on all earlier blocks and on the adversary's side information (a "block source"), the extractor is a strong extractor (its output is close to uniform even given the seed), and the seed is independent of every block. The argument replaces one block's output by uniform at a time, last block first.
- *Correlated blocks without such a conditional bound:* no sum is justified. The delta must come from a model of the joint source.
- *The seed itself:* if it is only close to uniform, its own distance is added once per independent seed, and the provisioning document has to say where a uniform seed comes from without assuming what it is trying to produce.

**Disposition: Agree with qualification.** The clarification belongs in Claim 7 and in the RESEARCH preconditions of section 2. It does not require choosing an extractor now; that remains deferred to Phase 5 under D-15. The Phase 5 provisioning document must cite the theorem it relies on; this response does not.

### TR-09: when retirement takes effect

**Finding.** Define epoch retirement linearization and the permitted behavior of in-flight operations and committed outbox packets.

**Evaluation.** The specification says retirement is "local and irreversible" (section 6), requires the model to include "retirement at the receiver while the sender is live" (section 9), and tests "no new allocation" (R09). It does not say:

- at what instant retirement takes effect relative to other transactions;
- what a send operation does if it burned before retirement and tries to seal after;
- what a receive operation does if it reserved an attempt before retirement and its check passes after;
- whether packets already committed to the outbox are still retransmitted;
- what the tombstone is and when it is written.

The model cannot be written without answers, because each is a transition. None of the possible answers endangers slot reuse: retirement never returns a slot to FREE. The choice is about simplicity and about what "retired" means to the user.

**Disposition: Agree.** This needs an owner ruling, D-24. Recommendation: retirement is one durable transaction that sets the epoch's status, and that commit is the point at which it takes effect. From then on the endpoint performs no action for that epoch: no burn, seal, transmit, reservation, check or acceptance. Every state-changing transaction re-checks the status inside the transaction and aborts if retired. An in-flight operation may finish computing, but its result is discarded: a constructed packet is never sealed or emitted, and a reserved attempt stays consumed. The retained epoch row with status RETIRED is the tombstone, written by the same commit; no slot state is deleted. The two endpoints retire independently, so a live sender can keep spending slots that a retired receiver will discard; that cost is stated, not prevented.

### TR-10: superseded and contradictory text

**Finding.** Resolve superseded or contradictory normative requirements in supporting documents. Identify the authoritative specification.

**Evaluation.** Confirmed instances:

| Where | Text | Conflict |
|---|---|---|
| THREAT_MODEL 3.2 | receiver "SHOULD give no network response" | SPECIFICATION section 2 says MUST NOT |
| THREAT_MODEL header, 3.3, 8 | "Applies to v0.1-draft"; after-import corruption "OPEN"; "OPEN items need an owner decision before Phase 1" | v0.2 section 6 excludes after-import corruption; the decisions were ruled |
| SECURITY_ARGUMENT header | "Applies to v0.1-draft" | v0.2 is current |
| IMPLEMENTATION_PLAN Phase 0 | "Remaining" items 1 to 4 | all done on 2026-12-01 |
| IMPLEMENTATION_PLAN Phase 1 | Entry "Phase 0 exit"; "the sender as a monotonic cursor"; "retry rule chosen under AM-16" | D-20 exception not cited; the cursor is optional in v0.2; AM-16 chose no retry rule |
| REVIEW_FINDINGS 4, 6, 7 | "None has been applied"; "Unresolved decisions"; "the specification has not yet been revised" | contradicted two lines earlier and by v0.2 |
| DECISION_LOG header and status key | "Nothing below is approved until the owner marks it so"; "Approved / Rejected (none yet)" | ten entries are DECIDED |
| DECISION_LOG D-17 | "Review: change" | AM-07 is applied in v0.2; no ruling is recorded |
| DECISION_LOG tunables | Lifetime Q "OPEN" | D-07 decided: no fixed ceiling |
| SPECIFICATION 7.3 | tier 1 "(fully tested)" | no test exists |

No document says which one governs when they disagree.

**Disposition: Agree.** Proposed rule, for the owner (D-25): SPECIFICATION.md at its current version is the only normative document. The others are supporting: THREAT_MODEL and SECURITY_ARGUMENT explain and justify, DECISION_LOG is the record of rulings and tunables, IMPLEMENTATION_PLAN says how, and the review documents are historical. A MUST or SHOULD in a supporting document has no force unless the specification says the same; on conflict the specification governs and the supporting document is corrected. Stale status text in supporting documents is corrected in the proposed revision commit, since correcting a statement that is no longer true needs no ruling. The D-17 gap is flagged for the owner to confirm.

### TR-11: the provisioning integrity contract

**Finding.** Clarify the provisioning integrity contract, distinguishing what formal modeling needs from implementation detail legitimately deferred.

**Evaluation.** SPECIFICATION section 6 requires a "private integrity check covering P, S and B and their layout", verification "against the same original manifest", activation after validation, and that "recovery re-validates the binding between ledger and package". It does not define the check, the binding, or the import states. Some of that is rightly left for later. The part the Phase 1 model needs is the lifecycle, because import and retirement are model actions (section 9).

Needed now, as an abstract contract:

- Per endpoint and epoch_id, the states ABSENT, STAGED (package persisted, inactive), ACTIVE, RETIRED, with transitions in that order only.
- Activation is one ledger commit and happens at most once per epoch_id per endpoint. Its preconditions: the package passed role, size and integrity validation, and the epoch_id is in no state other than STAGED at this endpoint, RETIRED included.
- A refused or interrupted import leaves no ACTIVE epoch. A STAGED package found at recovery stays inactive until an explicit import validates it again.
- The model treats "both endpoints' ACTIVE copies hold the same keys" (A8) as an assumption. Corruption that the check fails to detect, and corruption after import, are outside the model.

Legitimately deferred to Phases 2 and 5: the check algorithm and the size and placement of check values, per-slot or whole-package granularity, the package file format, how the ledger-to-package binding is encoded, and the handling procedure. Three constraints on those later choices are fixed now: check values never leave the secret package or the endpoint; no numbered security claim depends on the check; and its coverage is reported per corruption class tested, not as a probability.

**Disposition: Agree with qualification.** The summary could be read as asking for the check to be specified now. I do not think it should be: the check guards against accidents, no claim rests on it, and choosing it is implementation work. What is missing is the state contract above.

### TR-12: overbroad statements

**Finding.** Correct overbroad mathematical and operational statements identified during review.

**Evaluation.** The summary names none, so this is my own sweep of the reviewed text. Arithmetic in DECISION_LOG D-05 and SPECIFICATION section 12 was rechecked by hand and is correct.

| # | Where | Statement | Why it is too broad | Correction |
|---|---|---|---|---|
| 1 | SECURITY_ARGUMENT 4 item 3a and 5; THREAT_MODEL 3.3 | A difference in s or B "makes the slot fail authentication" | The last bit of S is unused, so flipping it changes nothing. A seed difference in used bits changes the tag by T' X for the difference matrix T', which is zero for some inputs. Only a mask difference always changes the tag | Mask mismatch always fails; seed mismatch usually fails and can go unnoticed |
| 2 | SECURITY_ARGUMENT Claim 1 | the transcript "is independent of the full vector of messages" | False literally when messages are chosen adaptively: a sender may choose message 2 equal to ciphertext 1. Nothing leaks, but the two are then dependent | State it as: the transcript has the same distribution whatever rule chooses the messages |
| 3 | SECURITY_ARGUMENT Claim 4 | changing slot, direction or epoch "is the impersonation case for that slot" | The target slot may already have a genuine packet the adversary has seen, which is the substitution case | Either case; the bound is 2^-128 in both |
| 4 | SECURITY_ARGUMENT A3 | A3 "rests on the durable ledger never losing a committed burn" | It also rests on construction happening once per burn (TR-06) | Name both |
| 5 | SPECIFICATION 2 | "MUST NOT send any network-visible response to any received packet" | Read literally it forbids transport acknowledgements, fetching from the relay, and the endpoint's own later messages | No response whose existence, content or timing depends on the result of processing a received packet |
| 6 | SPECIFICATION 7.2 | the sender "may keep spending pad on" a locked slot | Retransmitting an existing packet spends no pad | It may waste retries on that slot and cannot learn the message was lost |
| 7 | SPECIFICATION 8 | "only a user-triggered resend can bring about the delivery" | A packet already queued or delayed can still arrive | Only a user-triggered resend causes another transmission |
| 8 | SPECIFICATION 7.3 | tier 1 "(fully tested)": "process kill at any instruction" | No tests exist, and "any instruction" cannot be tested exhaustively | Required to be tested at each instrumented persistence boundary; kill elsewhere is supported by argument |
| 9 | SPECIFICATION 6 | "The check detects accidental corruption only" | Asserts detection as fact for an unspecified check | "Is intended to detect"; coverage reported per class tested (TR-11) |
| 10 | SPECIFICATION 2 | delta "summed over all extracted blocks" | TR-08 | See TR-08 |
| 11 | SPECIFICATION 9 | S5 "expected to keep passing" under receiver rollback | TR-05 | See TR-05 |
| 12 | SPECIFICATION 9 | liveness "without hostile exhaustion" | TR-04 | See TR-04 |

**Disposition: Agree with qualification.** Items 1 to 4 are corrected in the supporting documents in the proposed revision commit. Items 5 to 12 are specification text and are proposed in the amendment table. If the reviewer's list contains statements not found here, they remain open.

## 3. Proposed amendment table

Numbering continues from AM-18. "Applied" means applied in the proposed revision commit that follows this one, to supporting documents only. **No amendment is applied to SPECIFICATION.md.** Specification changes are proposals for a v0.3-draft, to be made after the owner rules.

| ID | From | Document and section | Change | Needs ruling | State |
|---|---|---|---|---|---|
| AM-19 | TR-01 | SECURITY_ARGUMENT 3, Claim 8 | Replace the proof with the stopped coupling (section 4 below). Statement and bound unchanged. Status stays "unreviewed, unadopted" | D-21 stays held | Applied |
| AM-19 | TR-01 | SPECIFICATION 5.3 | None. The pointer to Claim 8 as unadopted stays | D-21 | No change |
| AM-20 | TR-02 | SECURITY_ARGUMENT 1 (new 1.1), Claims 4, 5, 6, 8 | Add the definitions of genuine packet, MAC check, non-genuine check, F, Q and the counterfactual experiment; restate each claim over F; rewrite the Claim 5 proof with genuine processing preserved | No | Applied |
| AM-20 | TR-02 | THREAT_MODEL 4, rows G2 and G3 | G3 restated over F (tag check passes on a non-genuine packet), with inbox acceptance as a consequence | No | Applied |
| AM-20 | TR-02 | SPECIFICATION 5.3 | Define "successful forgery" as F; say Q counts MAC checks on non-genuine packets; say the bound covers a forged packet that passes the tag check and is then rejected for format | No | Proposed |
| AM-20 | TR-02 | SPECIFICATION 9, S4; 11, row X01 | In the ideal-MAC abstraction, no non-genuine check passes, where genuine means the committed outbox value; X01's third class notes that under an ideal MAC only a faulty sender can reach it | No | Proposed |
| AM-21 | TR-03 | SPECIFICATION 7.3 | Replace "The failure these tests aim at is loss of a committed burn" with the list: committed burn, committed attempt reservation, committed inbox-and-terminal transaction, committed retirement (which is also the tombstone) | Retirement part: D-24 | Proposed |
| AM-21 | TR-03 | SPECIFICATION 11, rows R11 and R12; new rows R16 to R19 | R11 and R12 keep the sender burn. R16: committed reservation survives. R17: committed inbox-and-terminal transaction survives; an uncommitted one recovers atomically with no delivery. R18: committed retirement and tombstone survive. R19: receiver-side negative control, synchronous commits disabled: a reservation is lost and more than R lifetime checks occur, and an acceptance is lost and repeated, each shown against a record outside the faulted state | R18: D-24 | Proposed |
| AM-21 | TR-03 | IMPLEMENTATION_PLAN Phase 4 item 2; THREAT_MODEL 6 and 8 (A4 evidence) | Match the above | No | Proposed, with the specification |
| AM-22 | TR-04 | SPECIFICATION 9, liveness paragraph; 8, liveness sentence | Replace the premise with the one in TR-04; add the unbounded-crash negative control | No | Proposed |
| AM-22 | TR-04 | IMPLEMENTATION_PLAN Phase 1 item 3 | Remove "the retry rule chosen under AM-16"; state the premise and the crash bound | No | Applied for the stale reference; the rest with the specification |
| AM-23 | TR-05 | SPECIFICATION 9, properties S1 to S9, history properties, negative-control sentences | Introduce the three property classes; split S5 into S5a, S5b, S5c; name H1, H2, H3; replace the control sentences with the table in TR-05; require the inbox to be modeled so that a duplicate is expressible | No | Proposed |
| AM-23 | TR-05 | IMPLEMENTATION_PLAN Phase 1 items 2, 2a, 4 | Remove the false network wire-value property (restrict it to values emitted by the legitimate sender); the control table follows the specification | No | Wire-value fix applied; the rest with the specification |
| AM-24 | TR-06 | SPECIFICATION 7.1 steps 2 to 4 and the restart paragraph | Add construction authority as in TR-06; state the three distinct notions; a failed or uncertain seal is never followed by a second construction | D-22 | Proposed |
| AM-24 | TR-06 | SPECIFICATION 9, S1 and variables; 11, new row R20 | S1 over construction events: at most one construction per slot, sealed or not; at most one seal, whose bytes equal the constructed bytes. R20: a second construction for a burned slot is refused, by another operation and by the same operation after a failed seal | D-22 | Proposed |
| AM-24 | TR-06 | SECURITY_ARGUMENT 2, A3 | A3 rests on the committed burn and on one construction per burn | No | Applied |
| AM-25 | TR-07 | SPECIFICATION 7, first paragraph; 11, rows R14 and R15; new row R21 | Per D-23. As recommended: exactly one write-capable connection per process, made by one factory that sets and reads back journal mode and synchronous and refuses otherwise; all other connections read-only. R21: a second write-capable connection cannot be obtained; a connection opened outside the factory with default settings is detected by the test | D-23 | Proposed |
| AM-25 | TR-07 | DECISION_LOG D-08; IMPLEMENTATION_PLAN Phase 3 item 1 | Match | D-23 | Proposed |
| AM-26 | TR-08 | SECURITY_ARGUMENT 1 (delta), Claim 7 | Define delta over the joint (vault, side information); applied once per experiment; conditions under which per-vault and per-block distances add; the identical-block example | No | Applied |
| AM-26 | TR-08 | SPECIFICATION 2, the delta sentence and the RESEARCH preconditions | Replace "summed over all extracted blocks" with: the delta of the joint distribution of all vault material in the accounting domain together with the adversary's side information, and, if computed as a sum, the stated conditions that justify adding (block independence or a conditional min-entropy bound; seed independence; treatment of any seed reuse) | No | Proposed |
| AM-27 | TR-09 | SPECIFICATION 6, last paragraph of custody rules; 7.1; 7.2; 9; 11, row R09 split, new row R22 | Per D-24. As recommended: retirement is one commit and takes effect at it; afterwards no action for the epoch; state-changing transactions re-check status; in-flight results discarded; the RETIRED row is the tombstone. R22: retirement between burn and seal, between reservation and acceptance, and with packets in the outbox | D-24 | Proposed |
| AM-28 | TR-10 | SPECIFICATION 1 (new sentence) | The authority rule of D-25 | D-25 | Proposed |
| AM-28 | TR-10 | THREAT_MODEL header, 3.2, 3.3, 8; SECURITY_ARGUMENT header; IMPLEMENTATION_PLAN Phase 0 and Phase 1 entry; REVIEW_FINDINGS 4, 6, 7; DECISION_LOG header, status key, tunables | Correct stale status and the SHOULD that v0.2 made a MUST NOT; mark superseded text as historical | No | Applied |
| AM-29 | TR-11 | SPECIFICATION 6 (new paragraph); 9 (import and retirement actions); 11, rows P01 and P02 | The import state contract of TR-11, the list of deferred choices and the three constraints on them. P01's bypass control uses a pad mutation chosen to keep the frame valid | No | Proposed |
| AM-30 | TR-12 | SECURITY_ARGUMENT Claim 1, Claim 4, 4 item 3a, 5; THREAT_MODEL 3.3 | Items 1 to 3 of the TR-12 table | No | Applied |
| AM-30 | TR-12 | SPECIFICATION 2, 6, 7.2, 7.3, 8 | Items 5 to 9 of the TR-12 table | No | Proposed |

AM-08 (active-secrecy statement in section 5.3) and AM-10 (optional receiver alarm) remain as they were: not applied.

## 4. Revised Claim 8, in outline

The full proof is in SECURITY_ARGUMENT.md. The statement is unchanged: the adversary's views for the two values of the secret bit are within statistical distance Q / 2^128 + 2 delta.

The idea, for a reader new to it. To show two random experiments are hard to tell apart, build both from the same dice so that they produce exactly the same output unless some rare event happens. Then no observer can tell them apart with advantage greater than the probability of that rare event. Building two experiments on shared dice is called a coupling. The repair is to share the dice only up to the rare event, and to roll each pad only when it is first needed.

1. **Pads are rolled when first read.** A pad is read in two situations only: when the sender constructs the slot's packet, and when the receiver decrypts after a tag check passes. Before the bad event F, every passing check is on a genuine packet, which exists only after the sender constructed it. So before F, the first read of every pad is the sender's.
2. **Shared part.** Both worlds share the adversary's randomness, every slot's seed and mask, and one uniform block C per slot. When the sender constructs slot j in world b with frame M_b, the pad is set to M_b + C, so the ciphertext is C in both worlds.
3. **Same view until F.** By induction over steps. A tag check reads only the received bytes, the seed and the mask, all shared, so its result is the same in both worlds whether it happens before or after the send. Genuine packets are identical. Accepting a genuine packet shows the adversary the same thing in both worlds (A6, A7). So the adversary's next action and next pair of frames are the same.
4. **Stop at F and finish separately.** If a non-genuine check passes, it does so at the same step in both worlds. From there each world draws fresh pads for every slot not yet read and continues as an honest run, with no relation to the other world required.
5. **Each world alone is a correct run.** Every pad, at its first read, is either C plus a value already determined (uniform and independent of the past, because C was unused until then) or freshly drawn. That is exactly how an honest run with a uniform vault looks when pads are revealed one at a time.
6. **Bound.** The views differ only if F happens, so their distance is at most Pr[F], which is at most Q / 2^128 by Claim 6 as repaired under TR-02.

The four cases TR-01 names map to steps 3 (verification before the send), 1 and 5 (deferred sampling), 3 (adaptive frames) and 4 (continuation after the first forgery).

What would still need a qualified reviewer: step 5's independence argument; that A6 and A7 are strong enough and no stronger than needed; and that crash timing, which the game treats as independent of plaintext and secrets, is correctly placed under A6.

## 5. Phase 1 entry-gate assessment

Two gates must not be confused.

**Gate A: Phase 0 exit** (SPECIFICATION section 13: independent review of construction, attack bound, assumptions and wire layout). **Not passed.** Unchanged by this review. Three AI reviews do not satisfy it (D-20). The third review found a proof defect in a claim the first two passed (Claim 5), which is evidence for the ruling, not against the design.

**Gate B: Phase 1 entry under the D-20 exception** (TEST-only modeling, no secrets). IMPLEMENTATION_PLAN states the entry condition as: D-14 decided, and "the model's assumptions, transition semantics and failure oracles agreed".

| Condition | State | Blocking item | Closes when |
|---|---|---|---|
| D-14 decided | Met | none | done 2026-12-01 |
| Transition semantics: sender construction | Not met | TR-06: the model's live-operation variable has no defined authority rule; S1 is stated over the wrong event | D-22 ruled; AM-24 in v0.3 |
| Transition semantics: epoch retirement | Not met | TR-09: five transitions undefined | D-24 ruled; AM-27 in v0.3 |
| Transition semantics: import lifecycle | Not met | TR-11: states and activation rule undefined | AM-29 in v0.3 |
| Failure oracles: negative controls | Not met | TR-05: two expectations false as written, several ambiguous | AM-23 in v0.3 |
| Liveness property | Not met | TR-04: the stated property is false with no adversary | AM-22 in v0.3 |
| Model's cryptographic abstraction | Minor gap | TR-02: "authentic packet predicate" should be tied to the committed outbox value | AM-20 (section 9 part) in v0.3 |
| Which document the model is checked against | Not met | TR-10: no authority rule; supporting documents contradict v0.2 | D-25 ruled; AM-28 |
| Owner confirmation to start | Not given | plan: "a phase does not start until the owner confirms" | explicit go-ahead |

Not gating Phase 1: TR-01 (Claim 8 is unadopted and the model abstracts cryptography), TR-03 (Phase 4 evidence), TR-07 (Phase 3 code), TR-08 (RESEARCH profile, Phase 5), and the TR-12 items outside section 9. Each should still be in v0.3 so the requirement exists before the phase that implements it.

**Assessment: Gate B is not met as of this commit.** It would be met when (1) the owner rules on D-22, D-24 and D-25; (2) AM-20 (section 9 part), AM-22, AM-23, AM-24, AM-27, AM-28 and AM-29 are applied as SPECIFICATION.md v0.3-draft; (3) the owner accepts v0.3 as the text the model is checked against; and (4) the owner gives the go-ahead. None of these needs a human cryptographer. D-23 can be ruled at the same time or left until Phase 3 entry.

Nothing in the third review argues for restarting the design, changing the cryptographic construction, or reversing a ruling of 2026-12-01.

## 6. Verification plan for the revised requirements

Nothing below has been run. Phases are those of the implementation plan. Each row names what would count as failure, and the control that shows the check is able to fail.

| Requirement | From | Phase | Method | Passes when | Negative control | Limits |
|---|---|---|---|---|---|---|
| Claim 5 and Claim 8 proofs | TR-01, TR-02 | 0 | Review by a human cryptographer | Reviewer accepts each step or supplies a correction | none possible | Gate A; the only evidence that counts for adoption of AM-08 |
| Forgery bound at toy size | TR-02 | 2 | Exact computation: one slot, tiny n and t, R = 1 and 2; maximize the probability of F over every adversary strategy by exhaustive search of the game tree, for the real and the counterfactual experiment | Computed maximum is at most q / 2^t, and real and counterfactual agree until F | Leak one extra bit of feedback per rejection; the maximum must exceed the bound | Evidence about the bound at toy size, not a proof, and says nothing about n = 8448 |
| Active-secrecy distance at toy size | TR-01 | 2 | Same toy system, exact distance between the two views for b = 0 and 1, maximized over strategies | Distance at most Q / 2^t | Make acceptance feedback depend on the decrypted frame; the distance must exceed the bound | As above. Feasibility of the search at even tiny sizes is unknown until tried |
| Bad-event bookkeeping in code | TR-02 | 3 | Stateful test: count MAC checks per slot against the cap for genuine, non-genuine, replayed and pre-send submissions; a forged-tag fixture (test profile, known keys) that passes the check with an invalid frame | Each check consumes one attempt; the fixture ends REJECTED_AUTHENTICATED_FORMAT with no inbox row and is recorded as a tag-pass event | Receiver that skips the reservation on replay; the count test must fail | Functional only |
| Receiver durability, Tier 2 | TR-03 | 4 | Fault-injecting storage layer at each receiver boundary (R16, R17) | No acknowledged reservation or acceptance is lost under the required settings | R19: synchronous commits disabled; a reservation is lost and lifetime checks exceed R; an acceptance is lost and repeated; both shown against an external record | Covers the software's use of flushes, not a physical disk. A surviving control under VM hard-stop is inconclusive |
| Retirement and tombstone durability | TR-03, TR-09 | 4 | Same layer at the retirement commit (R18) | Committed retirement survives; re-import of the epoch_id is refused after recovery | Synchronous commits disabled; retirement is lost and the epoch is active again | Depends on D-24 |
| Conditional liveness | TR-04 | 1 | TLC, liveness property with a bounded number of crashes during receive processing, R = 1 and 2 | Property holds | Remove the crash bound; TLC must produce the R-crash counterexample with no adversary action in it | Finite model; fairness assumptions stated in the write-up |
| Interrupted-attempt accounting | TR-04 | 3 | Subprocess kill after reservation, repeated R times with the genuine packet only | Slot LOCKED at recovery, no inbox row, lock surfaced to the user | Reservation moved after verification; the kill no longer consumes an attempt and the test must fail | Tier 1 only |
| Negative-control oracles | TR-05 | 1 | One TLC configuration per control and per expected property | Each "must fail" property fails with a saved counterexample; each "must keep passing" property passes in the same mutated model | The controls are themselves the negative controls. Added check: the unmutated model passes every property | A control that fails for an uninformative reason (S5b under rollback) is not counted |
| Redundant protections | TR-05 | 1, 3 | Remove protections one at a time and together, in the model and later in code | Single removal: named property holds; joint removal: it fails | as stated | Shows which protection is redundant with which |
| One-shot construction | TR-06 | 1, 3 | Model: S1 over construction events. Code (R20): a second operation, and the same operation after a failed and after an uncertain seal, attempt construction for a burned slot | Refused before any secret byte is read, shown by an instrumented vault read counter | Authority check removed; two constructions are recorded and the test fails. Model: authority not consumed, S1 fails | In-process only; cloning remains out of scope |
| Write connections | TR-07 | 3 | R21: enumerate connection creation paths; open a second connection through the API; open a raw connection with defaults and read back settings | No second write-capable connection through the API; the read-back test detects default settings | Factory with the read-back removed and a wrong setting applied; startup must refuse and the test must catch it if it does not | Also confirms or refutes the recalled SQLite behavior this finding rests on |
| Delta composition | TR-08 | 5 | Review of the provisioning document against the stated conditions | Each use of a sum cites the condition that justifies it and the theorem | Worked example in the document: identical raw blocks with a reused seed give identical outputs | Document review; no test can establish delta |
| Retirement semantics | TR-09 | 1, 3 | Model: retirement interleaved with every send and receive step, at each endpoint independently. Code (R22): retirement between burn and seal, between reservation and acceptance, with a non-empty outbox | After the retirement commit no state change, emission or inbox row for the epoch; consumed attempts stay consumed | Status re-check removed from the seal and acceptance transactions; a post-retirement seal or acceptance occurs and the test fails | Depends on D-24 |
| Document consistency | TR-10 | 0, each revision | Search supporting documents for MUST, SHOULD, OPEN, "not yet", "none yet", version references; compare each against the specification | No normative word in a supporting document without a matching specification clause; no stale status | Seed one contradictory sentence and confirm the search finds it | A text search finds wording, not meaning; a read-through is still needed |
| Import contract | TR-11 | 1, 2 | Model: import, crash, recovery and retirement actions over the four states. Code: P01, P02 extended with a STAGED package at recovery and a re-import after retirement | No ACTIVE epoch without validation; at most one activation per epoch_id; STAGED stays inactive | Activation before validation; a corrupted package becomes ACTIVE and the test fails. P01 bypass with a frame-preserving pad mutation shows altered plaintext accepted | The check's detection coverage is reported per class tested |
| Wording corrections | TR-12 | 0 | Second reader checks each corrected sentence against the stated reason | Each correction is narrower than the original and still true | none | Editorial |

## 7. Qualifications and remaining disagreements with the review

No finding is rejected. The points where my disposition differs from the summary as I read it:

1. **TR-02.** The bad event is "at least one non-genuine check passes"; what is counted and capped is checks, not passes. Same substance, different bookkeeping.
2. **TR-03.** Retirement and tombstone durability are lifecycle properties, not part of the cryptographic bound, and their tests wait on TR-09.
3. **TR-07.** I recommend mandating the single write-capable connection, not offering it as an alternative. The underlying SQLite fact is recalled, not re-verified.
4. **TR-08.** The composition rules are stated; no extractor is chosen and no theorem is cited. That stays in Phase 5.
5. **TR-11.** The integrity check itself should stay unspecified for now. What was missing is the import state contract.
6. **TR-12.** The reviewer's list was not supplied. Mine may not match it.

## 8. Owner decisions needed

Full entries are in DECISION_LOG.md (proposed revision commit). All are OPEN; none is assumed.

| ID | Question | Recommendation | Gates |
|---|---|---|---|
| D-22 | How is "one construction per slot" enforced inside a process? | In-memory one-shot construction authority, consumed before any secret read; S1 restated over constructions | Phase 1 |
| D-23 | Durability settings: validate every write-capable connection, or allow only one? | Only one, made by a validating factory; others read-only | Phase 3 (may be ruled now) |
| D-24 | When does retirement take effect, and what may in-flight operations and outbox packets do? | Takes effect at its commit; afterwards the endpoint does nothing for that epoch; in-flight results discarded; the RETIRED row is the tombstone | Phase 1 |
| D-25 | Which document governs on conflict? | SPECIFICATION.md alone is normative; the others are supporting | Phase 1 |
| D-17 | AM-07 (epoch_id rule) is in v0.2 but the log shows no ruling | Confirm as decided, or say otherwise | none |
| D-21 | Adopt AM-08? | Still no. The revised proof is unreviewed | RESEARCH claims |
| (file) | Commit `docs/SECOND_REVIEW_FOLLOWUP.md`? | Owner's file; not touched | none |

## 9. What was and was not done

Done: this response; a proposed revision of SECURITY_ARGUMENT.md, DECISION_LOG.md, THREAT_MODEL.md, IMPLEMENTATION_PLAN.md and REVIEW_FINDINGS.md in a separate commit, limited to the rows marked Applied above.

Not done: SPECIFICATION.md is unchanged at v0.2-draft. No TLA+ model, no application code, no test, no Phase 1 artifact. `docs/review_checks.ps1` was not run. No literature was re-audited. No security claim was promoted: Claim 8 remains unadopted, and the repaired Claim 5 proof, like every proof in the security argument, has been checked only by its author.
