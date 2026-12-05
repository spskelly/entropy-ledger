# Entropy Ledger: Security Argument

**Applies to:** SPECIFICATION.md v0.3-draft (v0.2 and v0.3 changed no cryptographic definition) | **Status:** Phase 0 review draft, not audited by a human cryptographer. Supporting document: on any conflict `SPECIFICATION.md` governs (D-25) | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md; 2026-12-04 after THIRD_REVIEW.md; 2026-12-05 after FOURTH_REVIEW.md (AM-31, AM-32: A5 and S2 explicit; Claims 5, 6, 7 and 8 tightened)

This document restates the cryptographic claims of the specification as numbered claims, each with its assumptions and a proof or a proof sketch, and says plainly what is not proved. It was derived independently from the specification text rather than copied from section 5.3. Where historical drafts disagreed, `REVIEW_FINDINGS.md`, `THIRD_REVIEW.md`, and `FOURTH_REVIEW.md` record the history.

Proof status: every proof below was written and checked by hand by AI reviewers. Nothing here has been machine-checked. The second review's script (`docs/review_checks.ps1`) enumerates Claims 2 and 3 for n = 3, t = 2 only. The exhaustive small-parameter check planned as spec test C02 remains the first mechanical confirmation owned by the project. The 2026-12-04 rewrites of Claims 5 and 8 were independently audited by the fourth AI review (`FOURTH_REVIEW.md`), which confirmed their core structure and applied four formal tightenings (AM-31, AM-32). Claim 8 remains unadopted by the specification until reviewed by a qualified human cryptographer (AM-08, D-21).

## 1. Notation

- n = 8448: bits of authenticated input X = bits(H || C), where H is the 32-byte header and C the 1024-byte ciphertext.
- t = 128: tag bits.
- Per slot secrets: P (8192 bits, pad), s (8575 bits, Toeplitz seed), B (128 bits, tag mask).
- T: the t-by-n binary matrix with T[i,j] = s[n-1+i-j], 0 <= i < t, 0 <= j < n. The index n-1+i-j ranges over 0..n+t-2, which is exactly the 8575 seed bits.
- tag(X) = T X + B over GF(2).
- R: MAC checks allowed per receive slot (spec value 8).
- N: slots per direction.
- Accounting domain: the set of pairs, epochs and endpoints a stated bound covers.
- Q: defined in section 1.1.
- delta: the statistical distance between two joint distributions: (all vault secrets in the accounting domain, the adversary's side information about them) as they really are, and (uniform secrets, the same side information, with the secrets independent of it). It is one number for the whole domain. See Claim 7 for when it may be computed as a sum.

Three terms used throughout, for readers new to them:

- **Statistical distance** between two distributions is the largest difference in probability they can assign to any event. If real keys are at distance delta from ideal keys, then no experiment of any kind, however powerful the observer, can have an outcome whose probability differs by more than delta between the two worlds. That is why a single number delta can be added to a bound.
- **Union bound**: the probability that at least one of several events happens is at most the sum of their individual probabilities. It needs no independence between the events, which is why it survives an adversary who adapts each attempt to what happened before.
- **Coupling**: a way of comparing two random experiments by building both from the same random choices. If the two builds produce exactly the same output except when some event E happens, then the statistical distance between the two outputs is at most Pr[E]. Each build, looked at alone, must still have exactly the distribution of the experiment it stands for; that is the part a coupling proof has to check.

### 1.1 Events and counting

These definitions are used by Claims 4 to 8 and are meant to be the only definitions of these words in the project.

- **Genuine packet** for a slot at a given moment: the exact 1,072 bytes that the sender has committed to its outbox for that slot, if that commit has happened by then. Before the commit there is no genuine packet for the slot. By A3 there is never more than one.
- **MAC check**: one evaluation of the tag comparison at the receiver. The receiver makes a check only after durably reserving an attempt on an eligible slot. A submission that is discarded before that point (wrong structure, unknown epoch, terminal slot, exhausted slot) is not a MAC check, and its outcome depends only on public information. A check that is interrupted after the reservation counts as a check.
- **Non-genuine check**: a MAC check on a packet that is not the genuine packet for its slot at that moment. This includes any check on a slot the sender has not yet sealed.
- **Bad event F** (the third review calls the same event BAD_MAC_ACCEPT): some non-genuine check passes. F is defined at the tag check. It does not matter what the receiver does next: the packet may be parsed and inserted into the inbox, or it may fail parsing and leave the slot REJECTED_AUTHENTICATED_FORMAT. Both are F.
- **Q**: the largest number of non-genuine checks that can occur in the accounting domain. It is a maximum fixed in advance and enforced by the system, not the count realized in a particular run. Since every MAC check, genuine or not, consumes one of the slot's R attempts (A4), Q is at most R times the number of receive slots in the domain.
- **Counterfactual experiment**: the real system with one change. Every non-genuine check is answered "fail", whatever the truth, and the receiver's state is updated as for a failed check. Genuine packets are processed exactly as in the real system, including acceptance and the slot becoming terminal.

"A forged packet is accepted into the inbox" is a special case of F, so every bound on Pr[F] is also a bound on forged acceptance.

## 2. Assumptions

Each claim lists which of these it uses. None of them is established by this document.

| ID | Assumption | Kind |
|---|---|---|
| A1 | All vault bits are uniform and mutually independent, and independent of everything else the adversary sees (ideal case, delta = 0). | Physical, unverifiable by testing |
| A2 | The adversary learns nothing about vault contents except through packets on the wire and the accept/reject outcome of MAC checks. In particular no timing, power, memory or storage leakage of P, s or B. | Implementation and platform |
| A3 | At most one distinct packet is ever constructed for a given (epoch, direction, slot) (spec property S1), and no constructed packet is exposed on the wire before its outbox commit (spec property S2). Rests on: the durable ledger never losing a committed burn, one-shot construction authority per burn (D-22), and emit-after-commit ordering (FOURTH_REVIEW FR-01). | Persistence and implementation |
| A4 | The receiver performs at most R MAC checks per slot over its whole lifetime, and none after a slot is terminal. Rests on: the receiver ledger never losing a committed attempt, and one-shot receive-check authority so interrupted reservations are never reclaimed (S5c). | Persistence and implementation |
| A5 | Endpoints are honest and run the specified code; the provisioning environment is trusted and retains no copy. | Trust |
| A6 | The traffic schedule (when and how many packets are sent), the timing of crashes, I/O errors and restarts, and all externally visible endpoint behavior are independent of plaintext content and of vault secrets, for as long as F has not occurred. Nothing is assumed, and nothing is claimed, about behavior after F. Note: storing variable-length `plaintext` in `inbox` can violate A6 under near-full disk conditions (`SQLITE_FULL` depending on payload length) unless disk headroom is maintained or inbox storage is padded (FOURTH_REVIEW FR-02). | Application and storage |
| A7 | What the adversary learns from a MAC check is at most one bit: whether it passed. For a genuine packet, anything further that is visible (accepted, already accepted, locked) is a function of the public delivery history only. | Implementation |
| A8 | Both endpoints hold bit-identical copies of the vault. | Provisioning and storage |

## 3. Claims

### Claim 1: passive perfect secrecy of packet contents

**Uses:** A1, A2, A3, A5, A6.

**Statement.** For any fixed message frame M, the pair (C, tag) is uniformly distributed over 8192 + 128 bits. For a whole conversation: the transcript of ciphertexts and tags has the same distribution, namely uniform, whatever rule is used to choose the message frames, including a rule that looks at earlier ciphertexts.

**Proof.** C = M + P with P uniform and independent of M, so C is uniform whatever M is (Shannon's one-time pad argument). tag = T X + B with B uniform and independent of (M, P, s), so conditional on any value of (M, C, T) the tag is uniform. By A3 only one such pair exists per slot. For the conversation, take the slots in the order they are used: each frame is fixed by what came before, the slot's P and B are fresh by A1, so that slot's pair is uniform given everything before it. The header is public and message-independent by A6.

**Why the statement is not "the transcript is independent of the messages".** If the sender chooses its second message to equal the first ciphertext, the messages and the transcript are plainly dependent, yet nothing has leaked. The right statement is about the observer: what the observer sees has the same distribution in every case, so it carries no information about which rule or which messages were used.

**Limits.** This says nothing about what the header, packet count, packet timing or the recipient's later behavior reveal. A message longer than 1021 bytes sent as several frames reveals its length to the nearest frame. Secrecy is "perfect" only at delta = 0; see Claim 7.

### Claim 2: the Toeplitz family is XOR-universal

**Uses:** A1.

**Statement.** For every nonzero D in GF(2)^n, T D is uniform over GF(2)^t when s is uniform.

**Proof.** Let j0 be the smallest index with D[j0] = 1. Row i of T D is the sum over j with D[j] = 1 of s[n-1+i-j]. Every index appearing in row i is at most n-1+i-j0, and the index n-1+i-j0 does appear (from j = j0). Rows 0..i-1 only involve indices at most n-1+(i-1)-j0. So row i contains a seed bit that no earlier row contains. Writing the t output bits in order, each is the sum of a fresh uniform bit and bits already accounted for, so the outputs are uniform and independent. The fresh indices n-1-j0 .. n+t-2-j0 lie inside 0..n+t-2 for every j0 in 0..n-1.

**Consequence.** For distinct X1, X2: Pr[T X1 + T X2 = d] = 2^-t for every d. This is the property the literature calls XOR-universal or 2^-t-almost-XOR-universal, and it is the best possible for a t-bit output.

**Hand check of the spec's small example.** n=3, t=2, s=1011: T[0,*] = s2 s1 s0 = 1 0 1, T[1,*] = s3 s2 s1 = 1 1 0. X = 110 gives T X = (1, 0). Mask 01 gives tag 11. The spec's example is correct.

### Claim 3: with the mask, the family is strongly universal

**Uses:** A1.

**Statement.** For distinct X1, X2 and any tags a1, a2: Pr[tag(X1) = a1 and tag(X2) = a2] = 2^-2t.

**Proof.** The event is equivalent to (T X1 + B = a1) and (T (X1 + X2) = a1 + a2). Fix any s satisfying the second condition; by Claim 2 the set of such s has probability 2^-t. For each such s, B is uniform and independent, so the first condition has probability 2^-t. Multiply.

### Claim 4: one fixed packet against one slot

**Uses:** A1, A2, A3, A5.

**Statement.** Fix a slot. Let (X', a') be a packet for that slot chosen by someone who knows nothing about the slot's (s, B) except, possibly, the genuine packet (X, a), and suppose (X', a') is not the genuine packet. Then a MAC check on (X', a') passes with probability at most 2^-128.

**Proof.** Two cases.

*No genuine packet is known to the chooser* (impersonation; this includes every check made before the sender has sealed the slot). The check passes when T X' + B = a'. B is uniform and independent of everything the chooser knows, so the probability is 2^-t.

*The genuine packet (X, a) is known* (substitution). If X' = X then a' differs from a and the check cannot pass. If X' differs from X, then by Claim 3 the probability that tag(X') = a' given tag(X) = a is 2^-2t / 2^-t = 2^-t.

Replaying (X, a) unchanged is not a non-genuine check and is not covered by this claim; it passes with certainty, as it should. A packet whose slot, direction or epoch field has been changed is checked under the secrets of the slot it now names, which are independent of the slot it came from; it is then a non-genuine packet for that slot, in whichever of the two cases applies there.

**Limit.** 2^-128 is not zero and cannot be made smaller with a 128-bit tag. In any authentication scheme with t-bit tags, a uniformly guessed tag succeeds with probability at least 2^-t, provided two things hold: some tag is valid for the input the guesser chose, and the receiver will actually perform a check on the submission. (Corrected 2026-12-04: the earlier wording omitted both conditions, THIRD_REVIEW TR-12. In this protocol a packet that fails the structural checks, or that names a terminal or exhausted slot, is never checked, and succeeds with probability zero.)

### Claim 5: adaptive multi-attempt bound for one slot

**Uses:** A1, A2, A3, A4, A5, A6 (secret-independence of scheduling and crashes), A7, A8.

**Statement.** Fix a slot. Consider an adversary who submits packets to that slot adaptively, choosing each submission after seeing the outcome of the previous ones; who may submit before the sender has sealed the slot, after, or both; who may replay the genuine packet; and who may choose or influence the plaintext. If at most q non-genuine checks can occur on the slot, the probability that any of them passes is at most q / 2^128.

**Proof.** Fix a deterministic adversary (a randomized one is a mixture of deterministic ones, so a bound that holds for each deterministic one holds for the mixture).

*Step 1: the counterfactual experiment agrees with the real one until F.* Run both on the same random choices. They treat genuine packets identically and treat failing non-genuine checks identically. They first differ at the first non-genuine check that truly passes, which the counterfactual experiment answers "fail". So if some non-genuine check passes in the real experiment, then in the counterfactual experiment the same check, on the same packet, is one that would truly have passed. Writing E_i for the event "the i-th non-genuine check on this slot in the counterfactual experiment occurs and its packet satisfies the true tag equation", the real event implies that some E_i occurs, with i between 1 and q.

*Step 2: what the adversary knows in the counterfactual experiment.* Let W stand for every random quantity other than this slot's (s, B): the secrets of all other slots, this slot's pad P, the honest users' own choices of messages, and any randomness in scheduling. The claim is that everything the adversary sees in the counterfactual experiment is a function of W alone until the slot's genuine packet exists, and a function of W and the genuine tag a from then on. To check this, go through what the receiver can do on this slot:

- discard a submission for a public reason: depends on public state only;
- answer a non-genuine check: always "fail", by construction;
- process the genuine packet: its check always passes (A8: the receiver holds the same s and B the sender used), and what is then visible depends on public history only (A7).

Whether a submission is the genuine packet is decided by comparing bytes with $(X, a)$. $X = H \| (M + P)$ is a function of $W$, since $M$ is chosen from the earlier view, which is a function of $W$. By A3 (including S2: no emission before outbox commit) and A2, an unsealed construction cannot expose $a$. Before seal, there is no genuine packet, so nothing in the counterfactual experiment depends on $(s, B)$. At the moment the slot is sealed, modify the game to hand the adversary the complete genuine packet $(X, a)$ immediately, even if it has not yet been transmitted. This early-gift modification is mathematically required (not merely defensive): without it, an adversarial submission made after seal and before transmission would test `is (X', a') == (X, a)` against an unrevealed $a$, potentially leaking one bit about $a$ into the counterfactual view. Because any real adversary can simulate itself in the early-gift game by ignoring the gift until transmission occurs, upper-bounding $\Pr[F]$ for all early-gift adversaries implies the same bound for all real adversaries. In the early-gift counterfactual experiment, $(s, B)$ enters the adversary's view solely through the tag $a$ at seal time, and the entire view is a function of $W$ before seal and of $(W, a)$ from seal onward.

*Step 3: each E_i has probability at most 2^-t.* The packet (X', a') submitted in the i-th non-genuine check is, by step 2, a function of W if the slot is unsealed at that moment, and a function of (W, a) if it is sealed. In the first case, fix W: the packet is then fixed, B is uniform and independent of W, and Claim 4 (impersonation) gives 2^-t. In the second case, fix W and a: X, X' and a' are then fixed, (X', a') differs from (X, a) because the check is non-genuine, and Claim 4 (substitution) gives at most 2^-t conditional on tag(X) = a. Averaging over W and a keeps the bound.

*Step 4.* By the union bound, the probability that some E_i occurs is at most q * 2^-t.

**Why genuine packets are left alone in the counterfactual experiment.** The first version of this proof forced every adversarial submission to fail. That is wrong for a replay of the genuine packet: it would pass with certainty, so the per-attempt bound of 2^-128 is false for it, and forcing it to fail would leave the slot OPEN where the real system has it ACCEPTED, so the two experiments would not agree. The theorem is about non-genuine packets, and only those are forced to fail.

**Why the union bound and not a product.** Rejections do leak: each failed attempt rules out some keys, so later attempts are not independent of earlier ones. The union bound does not need independence, which is exactly why it is the right tool here. It is slightly loose, not unsafe.

**What breaks it.** Any feedback richer than accept/reject (A7, A2). A tag comparison that leaks how many leading bytes matched would let attempts build on each other and the bound would no longer hold. A timing signal that depends on s would do the same. See REVIEW_FINDINGS F-02.

### Claim 6: cumulative bound

**Uses:** Claim 5, A1, A5.

**Statement.** Over the accounting domain, Pr[F] <= Q / 2^128. With the per-slot cap, Q <= R times the number of receive slots in the domain. For one pair, one epoch: Q <= 2 N R.

**Proof.** Apply the early-gift counterfactual experiment of Claim 5 to every slot in the accounting domain at once: every genuine packet is handed to the adversary at its seal step, genuine packet processing is preserved, and every non-genuine check on every slot is forced to fail. Number the non-genuine checks of this counterfactual experiment in the order they occur, 1 to Q at most, and let E_k be the event that the k-th one occurs and would truly pass. The k-th check lands on some slot, which may itself depend on the run. Fix any slot j and let W_{-j} stand for all randomness except slot j's (s_j, B_j). Until slot j is sealed, nothing in the counterfactual experiment depends on (s_j, B_j); therefore, for fixed W_{-j}, the number of total non-genuine checks before slot j's seal—and hence whether the k-th check occurs before or after slot j is sealed—is determined by W_{-j} alone. Applying Claim 5 steps 2 and 3 conditioned on W_{-j} (when the k-th check is before slot j's seal) or on (W_{-j}, a_j) (when it is after slot j's seal), the indicator "the k-th check occurs and lands on slot j" and the submitted packet are fixed by the conditioned variables, while (s_j, B_j) remains uniform subject at most to tag_j(X_j) = a_j. Thus the probability that the k-th check lands on slot j and would pass is at most 2^-t times the probability that it lands on slot j. Summing over all slots j in the domain gives Pr[E_k] <= 2^-t. As in Claim 5 step 1, F in the real experiment implies that some E_k occurs, and the union bound gives Q * 2^-t.

A1 is used where step 2 treats the other slots' secrets as part of W: transcripts of other slots, and the outcomes of checks on them, tell the adversary nothing about slot j's (s, B) only because the slots' secrets are independent.

**Numbers.** R = 8, N = 10^6: Q <= 1.6 * 10^7 = 2^23.93, bound 2^-104.07. The spec's "about 2^-104.1" is correct. The bound grows linearly with every epoch and pair in the accounting domain, so the domain has to be stated for the figure to mean anything; see decision D-07.

### Claim 7: non-ideal entropy

**Uses:** nothing beyond the definition of delta.

**Statement.** Let delta be as defined in section 1 for the accounting domain of a bound. Then Pr[F] in the real system is at most the ideal bound plus delta, and Claim 1 becomes: the adversary's views under any two message-choosing rules are within statistical distance 2 * delta.

**Proof.** Any event in the real system is the outcome of an experiment run on (vault, side information). Replacing the real pair by the ideal pair changes the probability of any outcome by at most delta, by the definition of statistical distance. For secrecy, go from one real view to its ideal counterpart (delta), across (zero, by Claim 1), and back to the other real view (delta).

**How delta is used, and how it is not.**

- delta is added once per experiment. It is not added per slot, per attempt or per claim. Claim 6 with a real vault is Q / 2^128 + delta, not Q times anything.
- delta is a property of the whole domain jointly, about 3.4 * 10^10 bits for one pair with N = 10^6, including dependence between slots and any side information the adversary has about the source. It is not a per-bit bias.
- No finite set of statistical tests can upper-bound delta. Tests can only reject particular defects. A value for delta can only come from a physical model of the source plus an information-theoretic extraction step whose error is proved from that model.
- If uniformity of the conditioned output is justified by a cryptographic hash, block cipher or DRBG, it is a computational or heuristic claim, and the argument in this document no longer holds as stated. A seeded universal hash used as an extractor is different: its error is proved from the source's min-entropy and the seed's independence, with no computational assumption. See REVIEW_FINDINGS F-01.

**When delta may be computed as a sum.** A provisioning document will want to bound delta by adding up smaller errors. That is valid only under stated conditions. The following are standard facts recalled by the reviewer; they were not re-verified in sources for this revision, and the Phase 5 provisioning document must cite the theorems it uses.

- *Independent vaults.* If the vaults in the domain come from independent sources with independent extractor seeds, the domain's delta is at most the sum of the vaults' deltas. (The distance between two product distributions is at most the sum of the distances of the factors.)
- *Many blocks extracted from one source with one reused seed.* The per-block extractor errors may be added if all three of these hold: each raw block $X_k$ has its stated min-entropy (worst-case or average conditional min-entropy) conditional on all earlier raw blocks $(X_1, \dots, X_{k-1})$ and on the adversary's side information $E$; the extractor is a strong extractor, meaning its output is close to uniform even given the seed; and the seed is **jointly independent** of all raw blocks and the adversary's side information $(X_1, \dots, X_m, E)$ (not merely pairwise independent of each block). The hybrid argument replaces one block's output with true uniform bits at a time, starting from the last block.
- *Correlated blocks with no conditional bound.* No sum is justified. The extractor's guarantee for one block says nothing about how two outputs relate. The extreme case shows why: if the source emits the same raw block twice and the seed is reused, the two outputs are identical. In this protocol that is two slots with the same pad, which is the pad-reuse failure, produced with every per-block figure looking perfect. The third review gives the same point in its plainest form: fill every slot with a copy of one perfectly uniform block. Each slot examined alone is ideal; the vault is useless.
- *The seed.* If the seed is only close to uniform, its own distance is added once for each independent seed. The provisioning document has to say where a uniform, independent seed comes from without assuming the thing it is trying to produce.

### Claim 8: secrecy against an active adversary

**Status:** not adopted by the specification (AM-08, D-21). The proof below was rewritten on 2026-12-04 (THIRD_REVIEW TR-01) and audited and tightened on 2026-12-05 (FOURTH_REVIEW FR-01, FR-02). It has not been reviewed by a human cryptographer. Until then, the supported statements are Claim 1 (passive secrecy) and Claim 6 (authentication).

**Uses:** A1 to A8, Claim 6.

**The game.** A secret bit b is fixed. The adversary runs the whole system: for each send it supplies two valid frames (M0, M1), chosen adaptively from everything it has seen, and the sender encrypts M_b in the next slot. The adversary sees every packet, may drop, reorder, replay and inject at will, before or after the corresponding send, subject to the receiver's attempt caps, and learns what A7 allows. Crashes and restarts may occur on a schedule that A6 makes independent of plaintext and secrets. The adversary finally guesses b.

**Statement.** The adversary's views for b = 0 and b = 1 are within statistical distance min(1, Q / 2^128 + 2 * delta). Equivalently, its probability of guessing b exceeds one half by at most half of that. (The cap at 1 is there because a statistical distance can never exceed 1; without it the formula would be true but meaningless for a very large Q or delta.)

**Proof (delta = 0 first).**

Showing that each world is close to a common "reject everything" world and then using the triangle inequality would give 2 * Q / 2^128. To get a single term, the two worlds are built as a coupling in which F is literally the same event in both. The coupling is shared only up to F. After F the two worlds are allowed to go their own ways, because the claim says nothing about what the adversary learns after F; all that is needed after F is that each world is still a correctly distributed run.

*Step 1: pads can be drawn when first read.* In an honest run with an ideal vault, every slot's pad is uniform and independent of everything else. A run generated by drawing all pads at the start has therefore the same distribution as a run generated by drawing each pad at the moment something first reads it, uniformly and independently of everything generated so far. A pad is read in exactly two situations: when the sender constructs the slot's packet, and when the receiver decrypts after a MAC check has passed. Before F, every check that passes is on a genuine packet, and a genuine packet exists only after the sender constructed it. So before F, the first read of any pad is by the sender.

*Step 2: the shared part.* Fix the adversary's own random choices and the crash schedule. Draw, for every slot, a seed s, a mask B and a uniform 8192-bit block C, all independent. Both worlds use the same values of all of these. Whenever the sender, before F, constructs the packet for a slot in world b with frame M_b, define that slot's pad in world b as P_b = M_b + C. The ciphertext is then C in both worlds.

*Step 3: the two worlds show the adversary the same thing up to and including the step at which F occurs.* By induction over the steps of the run. Suppose the views agree so far. Then the adversary's next action is the same in both worlds, and if it is a send request, the pair (M0, M1) is the same.

- *A send.* The packet is (H, C, T (H || C) + B) in both worlds. Both frames are valid, so the sender's validation behaves the same, and by A6 nothing else visible depends on which frame was used.
- *A submission that is discarded without a check.* Decided by public state, which is the same.
- *A MAC check*, whether the slot has been sealed yet or not. The check reads the received bytes and (s, B), and never the pad. All of these are shared, so the check passes in both worlds or fails in both. If it fails, the attempt counter and slot state change identically.
- *A passing check on the genuine packet.* The receiver decrypts to M_0 in one world and M_1 in the other. Both parse (they were validated at the sender by the same function), the slot becomes ACCEPTED in both, and by A7 and A6 what the adversary can see is the same.
- *A passing check on a non-genuine packet.* This is F. It occurs at this step in both worlds, on the same packet.

So the views agree at every step before F, and F happens in both worlds or in neither, at the same step.

*Step 4: after F.* If F occurs, then from that point onward (including decryption of the forged packet that triggered F), discard all unused shared blocks C and run each world separately as the honest system from its current state, drawing a fresh independent uniform pad lazily at the first read of every slot whose pad has not yet been defined. Nothing is assumed about how the two continuations relate.

*Step 5: each world, alone, is a correctly distributed run of the real game.* Look at world b alone and at each pad at the moment it is first read. If that is a sender construction before F, the pad is M_b + C, where C has not been used for anything until this moment (one construction per slot, A3) and is uniform and independent of everything generated so far, while M_b is fixed by what was generated so far. A uniform block added to a value fixed by the past is uniform and independent of the past. If the first read is after F, the pad is freshly drawn. In every case the pad is uniform and independent of the past at first read, and the seeds and masks are uniform and independent throughout. By step 1 that is exactly the distribution of the real game with bit b.

*Step 6: bound.* The two views are identical unless F occurs. By the coupling principle (section 1), the statistical distance between the view for b = 0 and the view for b = 1 is at most Pr[F]. Because each world is a correctly distributed real run (step 5), Pr[F] is the probability of F in the real game, and Claim 6 bounds it by Q / 2^128. Claim 6's proof covers adaptively chosen plaintexts, replays of genuine packets, and checks made before the send.

**Non-ideal vault.** The real game with bit b and a real vault is within delta of the real game with bit b and an ideal vault (Claim 7; delta is counted once per world). Going from the real world 0 to the ideal world 0, across to the ideal world 1, and back to the real world 1 adds 2 * delta.

**Where the four difficult cases are handled.**

| Case | Where |
|---|---|
| The adversary gets a packet checked on a slot before the sender has constructed that slot's packet | Step 3, MAC check: the check never reads the pad, so its result is shared whether or not a pad has been defined. If it passes, that is F |
| Deferred sampling of pads, including slots never sent | Steps 1 and 5: a pad is defined at first read; a slot never read needs no pad |
| Adaptive choice of plaintext | Step 3: the frames are a function of the view, which is the same in both worlds before F. Step 5: M_b is fixed by the past when C is first used |
| Continuation after the first MAC-valid forgery | Step 4: each world continues honestly on its own. The bound needs only that each world remains a correct run, not that they agree |

**Meaning.** Against an active adversary, secrecy is statistical with a stated error, not perfect. The spec's phrase "perfect secrecy" is accurate only for a passive adversary and delta = 0.

**Why F matters for secrecy and not only for authenticity.** If a modified ciphertext C + Delta passes the tag check, the receiver decrypts to M + Delta and then reveals, through the format check and through whatever the application does next, a function of M + Delta. Because the adversary chose Delta, this is information about M. This is why F is defined at the tag check and includes a forged packet that is later rejected for format. The claim says nothing about how much is revealed after F; it only bounds the probability that F happens at all.

**Points a reviewer should check.** Step 5's independence argument, in particular that C is untouched before the slot's construction and that nothing before F depends on a pad that has not been read. Step 3's reliance on A6 and A7, which are strong: any visible difference in how the receiving application treats two different messages, before F, falls outside the claim. Whether treating crashes and storage errors as independent of plaintext and secrets (A6) is justified for the implementation—in particular, storing variable-length `plaintext` in `inbox` can cause a near-full disk (`SQLITE_FULL`) to depend on payload length unless disk headroom is guaranteed or inbox rows are fixed-length (FOURTH_REVIEW FR-02). Whether "locked" and "already accepted" outcomes really are functions of public history alone in the final state machine.

## 4. What is not claimed or not proved

1. Nothing about the implementation. No code exists. Every claim is about the mathematical objects in the specification.
2. Nothing about entropy quality. A1 is assumed.
3. No protection once A3 fails. If two different packets are ever constructed for one slot (rollback, clone, lost commit, a second construction inside one process), the XOR of the two plaintext frames is revealed outright, and the two tags reveal T (X1 + X2), which is 128 linear equations on the seed.
3a. No integrity once A8 fails in the pad. The tag covers the header and ciphertext and is computed from s and B only. If the two copies of P differ in some bit, the packet still authenticates and the receiver accepts a frame that differs from what was sent in exactly that bit. A difference in B alone always makes the genuine packet fail its check. A difference in s usually does, but not always: the last stored bit of S is unused, and a difference in the used bits changes the tag only when the difference matrix applied to the particular X is nonzero. A difference in both can also cancel for a particular X. So a mismatch involving the seed can go unnoticed on some packets.
4. No bound once A4 fails. A receiver whose ledger is rolled back grants fresh attempts; Q is then unbounded by R.
5. No sender non-repudiation and no third-party verifiability: both endpoints hold the same keys.
6. No forward secrecy: the spec retains used pads on disk, so later theft of either vault decrypts all recorded traffic for that epoch.
7. No hiding of traffic existence, volume, timing, direction, epoch or slot index.
8. No availability. An adversary who can inject can make slots permanently unusable; an adversary who can drop can stop everything. Crashes during receive processing consume attempts too, with no adversary (THIRD_REVIEW TR-04).
9. No composition statement in a formal framework (for example universal composability). Claims 5, 6 and 8 are stand-alone game-style bounds.
10. Nothing about what the adversary learns after F.

## 5. Which assumption protects which claim

| If this fails | Then |
|---|---|
| A1 (uniform, independent vault) | Every bound gains delta, once per experiment; delta may be unknowable |
| A2, A7 (no leakage beyond accept/reject) | Claims 5, 6, 8 have no stated bound |
| A3 (one packet per slot) | Claim 1 fails completely for the affected slots; Claim 4 weakens |
| A4 (attempt cap durable) | Claims 6 and 8 lose their numeric bound |
| A5 (honest endpoints, clean provisioning) | Everything |
| A6 (schedule, crashes and visible behavior independent of plaintext and secrets) | Claim 1 holds for contents but the schedule itself leaks; Claim 8 does not apply |
| A8 (identical vault copies) | Pad mismatch: wrong plaintext accepted as authentic. Mask mismatch alone: slot unusable. Any mismatch involving the seed: slot usually unusable, occasionally unnoticed. Claim 5's step 2 also uses A8 (the genuine packet always passes) |

## 6. Possible reduction in key cost (not adopted)

The spec gives every slot its own Toeplitz seed (1072 bytes). The classical Wegman-Carter scheme instead keeps one secret hash function for many messages and spends only a fresh one-time mask per tag. Applied here, a direction would hold one seed s for the whole epoch and each slot would hold P and B only: 1040 secret bytes per slot instead of 2112, or about 1.02 secret bytes per payload byte instead of 2.07.

Why this is plausible: each tag T X + B with fresh B reveals nothing about T, so Claim 4 still holds per attempt. What changes is the multi-attempt analysis, because rejections on one slot now carry information about a key shared with every other slot. The literature has results for exactly this setting; section 7 records what was verified. This is a proposal for review under spec research question Q4. It is not part of the current argument, and adopting it would require rewriting Claims 5 and 6 and re-reviewing them.

## 7. Literature

See the "Literature verification" section of REVIEW_FINDINGS.md for the list of sources checked on 2026-12-01, what each was confirmed to say, and which claims above rest on them. No source was re-read for the 2026-12-04 revision; the composition facts in Claim 7 are marked as recalled.
