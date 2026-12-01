# Entropy Ledger: Security Argument

**Applies to:** SPECIFICATION.md v0.1-draft | **Status:** Phase 0 review draft, not audited | **Date:** 2026-12-01 | **Revised:** 2026-12-01 after SECOND_REVIEW.md (Claims 6 and 8, assumptions A6 to A8)

This document restates the cryptographic claims of the specification as numbered claims, each with its assumptions and a proof or a proof sketch, and says plainly what is not proved. It was derived independently from the specification text rather than copied from section 5.3. Where the two disagree, REVIEW_FINDINGS.md records the difference.

Proof status: every proof below was written and checked by hand by an AI reviewer. Nothing here has been machine-checked. The second review's script (`docs/review_checks.ps1`) enumerates Claims 2 and 3 for n = 3, t = 2 only; it was not run as part of this revision. The exhaustive small-parameter check planned as spec test C02 remains the first mechanical confirmation owned by the project. The proof of Claim 8 was written after the second review and has not been reviewed by anyone.

## 1. Notation

- n = 8448: bits of authenticated input X = bits(H || C), where H is the 32-byte header and C the 1024-byte ciphertext.
- t = 128: tag bits.
- Per slot secrets: P (8192 bits, pad), s (8575 bits, Toeplitz seed), B (128 bits, tag mask).
- T: the t-by-n binary matrix with T[i,j] = s[n-1+i-j], 0 <= i < t, 0 <= j < n. The index n-1+i-j ranges over 0..n+t-2, which is exactly the 8575 seed bits.
- tag(X) = T X + B over GF(2).
- R: verification attempts allowed per receive slot (spec value 8).
- N: slots per direction. Q: a maximum, fixed in advance, on the total number of adversarial verification attempts across every slot, direction, epoch and pair in the system. Q is a budget that the system enforces (through R and the number of slots provisioned), not the count realized in a particular run that an adversary chose when to stop.
- delta: statistical distance between the real joint distribution of all vault secrets (given everything the adversary knows about them) and the uniform distribution.

Two terms used throughout, for readers new to them:

- **Statistical distance** between two distributions is the largest difference in probability they can assign to any event. If real keys are at distance delta from ideal keys, then no experiment of any kind, however powerful the observer, can have an outcome whose probability differs by more than delta between the two worlds. That is why a single number delta can be added to every bound below.
- **Union bound**: the probability that at least one of several events happens is at most the sum of their individual probabilities. It needs no independence between the events, which is why it survives an adversary who adapts each attempt to what happened before.

## 2. Assumptions

Each claim lists which of these it uses. None of them is established by this document.

| ID | Assumption | Kind |
|---|---|---|
| A1 | All vault bits are uniform and mutually independent, and independent of everything else the adversary sees (ideal case, delta = 0). | Physical, unverifiable by testing |
| A2 | The adversary learns nothing about vault contents except through packets on the wire and the accept/reject outcome of verification attempts. In particular no timing, power, memory or storage leakage of P, s or B. | Implementation and platform |
| A3 | At most one distinct packet is ever produced for a given (epoch, direction, slot). This is spec property S1 and it rests on the durable ledger never losing a committed burn. | Persistence |
| A4 | The receiver performs at most R tag verifications per slot over its whole lifetime, and none after a slot is terminal. Rests on the receiver ledger never losing a committed attempt. | Persistence |
| A5 | Endpoints are honest and run the specified code; the provisioning environment is trusted and retains no copy. | Trust |
| A6 | The traffic schedule (when and how many packets are sent) and all externally visible endpoint behavior are independent of plaintext content, for as long as no forged packet has passed a tag check. Nothing is assumed, and nothing is claimed, about behavior after that event. | Application |
| A7 | What the adversary learns from submitting a packet is at most one bit: whether the tag check passed. For a genuine packet, anything further that is visible (accepted, already accepted, locked) is a function of the public delivery history only. | Implementation |
| A8 | Both endpoints hold bit-identical copies of the vault. | Provisioning and storage |

## 3. Claims

### Claim 1: passive perfect secrecy of packet contents

**Uses:** A1, A2, A3, A6.

**Statement.** For any fixed message frame M, the pair (C, tag) is uniformly distributed over 8192 + 128 bits and is independent of M.

**Proof.** C = M + P with P uniform and independent of M, so C is uniform and independent of M (Shannon's one-time pad argument). tag = T X + B with B uniform and independent of (M, P, s), so conditional on any value of (M, C, T) the tag is uniform. Hence the joint distribution of (C, tag) does not depend on M. By A3 only one such pair exists per slot, and by A1 slots are independent, so the full transcript of ciphertexts and tags is independent of the full vector of messages. The header is public and message-independent by A6.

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

### Claim 4: single-attempt forgery

**Uses:** A1, A2, A3.

**Statement.** An adversary who submits one packet for a slot succeeds in getting a packet accepted that the sender did not produce with probability at most 2^-128, whether or not the genuine packet for that slot has been seen.

**Proof.** If no genuine packet has been seen (impersonation), the adversary must name (X', a') with T X' + B = a'; B is uniform and unknown, so the probability is 2^-t. If the genuine (X, a) has been seen (substitution), a different packet is either the same X with a different tag, which can never verify, or a different X', which by Claim 3 verifies with probability 2^-t conditional on (X, a). Replaying (X, a) unchanged is not a forgery. Changing the slot, direction or epoch field of a packet makes the receiver use a different, independent key, which is the impersonation case for that slot.

**Limit.** 2^-128 is not zero and cannot be made zero: for any authentication scheme with t-bit tags, guessing a tag succeeds with probability at least 2^-t.

### Claim 5: adaptive multi-attempt bound for one slot

**Uses:** A1, A2, A3, A4, A7.

**Statement.** Against one slot, an adversary who makes up to q verification attempts, choosing each attempt after seeing the outcome of the previous ones, and who may also see the genuine packet at any point and influence its plaintext, gets at least one forgery accepted with probability at most q / 2^128.

**Proof.** Fix a deterministic adversary (a randomized one is a mixture of deterministic ones). Define the forced experiment: identical to the real one except that every adversarial attempt is answered "reject" regardless of the truth. In the forced experiment the adversary's attempts are a fixed sequence, each a function only of the genuine packet (X, a) if it has been seen by then. Let E_k be the event that the k-th attempt of the forced experiment would in truth have verified. By Claim 4 applied to the fixed function producing attempt k, Pr[E_k] <= 2^-t. This step uses the fact that in the forced experiment the adversary's knowledge of (s, B) is exactly the genuine packet and nothing else; the plaintext may be adversarially chosen because X = H || (M + P) is independent of (s, B) for every M.

The real and forced experiments are identical up to the first truly successful attempt. So "some attempt succeeds in the real experiment" implies "some E_k occurs", and by the union bound the probability is at most q * 2^-t.

**Why the union bound and not a product.** Rejections do leak: each failed attempt rules out some keys, so later attempts are not independent of earlier ones. The union bound does not need independence, which is exactly why it is the right tool here. It is slightly loose, not unsafe.

**What breaks it.** Any feedback richer than accept/reject (A7, A2). A tag comparison that leaks how many leading bytes matched would let attempts build on each other and the bound would no longer hold. A timing signal that depends on s would do the same. See REVIEW_FINDINGS F-02.

### Claim 6: cumulative bound

**Uses:** Claims 5, A1.

**Statement.** Over the whole system, Pr[any forgery is ever accepted] <= Q / 2^128, where Q counts every adversarial verification attempt on every slot. With the per-slot cap, Q <= R times the number of receive slots in existence. For one pair, one epoch: Q <= 2 N R.

**Proof.** Union bound over slots. The final inequality needs no independence between the per-slot events. The per-slot bound itself does use A1: Claim 5 is applied to one slot while the adversary also holds the transcripts of every other slot, and that is harmless only because the other slots' secrets, and therefore their transcripts, are independent of this slot's (s, B).

**Numbers.** R = 8, N = 10^6: Q <= 1.6 * 10^7 = 2^23.93, bound 2^-104.07. The spec's "about 2^-104.1" is correct. The bound grows linearly with every epoch and pair ever provisioned, so a lifetime budget has to be stated for it to mean anything; see decision D-07.

### Claim 7: non-ideal entropy

**Uses:** nothing beyond the definition of delta.

**Statement.** If the vault is at statistical distance delta from ideal (A1 relaxed), every probability bound above increases by at most delta, and Claim 1 becomes: the adversary's view for any two message vectors is within statistical distance 2 * delta.

**Proof.** Definition of statistical distance, applied to the event in question; for secrecy, triangle inequality through the ideal view.

**Limits, and they are serious.**

- delta is a property of the whole vault jointly, about 3.4 * 10^10 bits for N = 10^6, including dependence between slots and any side information the adversary has about the source. It is not a per-bit bias.
- No finite set of statistical tests can upper-bound delta. Tests can only reject particular defects. A value for delta can only come from a physical model of the source plus an information-theoretic extraction step whose error is proved from that model.
- If uniformity of the conditioned output is justified by a cryptographic hash, block cipher or DRBG, it is a computational or heuristic claim, and the argument in this document no longer holds as stated. A seeded universal hash used as an extractor is different: its error is proved from the source's min-entropy and the seed's independence, with no computational assumption. See REVIEW_FINDINGS F-01.

### Claim 8: secrecy against an active adversary

**Status:** proof written out after the second review pointed out that the first version did not justify its bound. Unreviewed. The specification should not adopt this claim (amendment AM-08) until it has been checked; until then the supported statements are Claim 1 (passive secrecy) and Claim 6 (authentication).

**Uses:** A1 to A8.

**The game.** A secret bit b is fixed. The adversary runs the whole system: for each send it supplies two valid frames (M0, M1), chosen adaptively from everything it has seen, and the sender encrypts M_b in the next slot. The adversary sees every packet, may drop, reorder, replay and inject at will up to the attempt budget Q, and learns what A7 allows. It finally guesses b.

**The bad event F.** F occurs at the first moment the receiver's tag check passes on a packet that is not the genuine packet for its slot. F is defined at the tag check, so it includes a forged packet that goes on to fail parsing (REJECTED_AUTHENTICATED_FORMAT), not only one that reaches the inbox.

**Statement.** The adversary's views for b = 0 and b = 1 are within statistical distance Q / 2^128 + 2 * delta. Equivalently, its probability of guessing b exceeds one half by at most half of that.

**Proof (delta = 0 first).** Showing that each world is close to a common "reject everything" world and then using the triangle inequality would give 2 * Q / 2^128. To get a single term, the two worlds are instead built on the same random choices, so that F is literally the same event in both. This technique is called a coupling.

Fix the adversary's own random choices. Draw, for every slot, a uniform ciphertext block C, a seed s and a mask B, all independent. In world b, define that slot's pad as P_b = M_b + C, where M_b is the frame the adversary supplied for that slot in world b.

1. *Each world is distributed correctly.* C is fresh and independent of everything drawn or seen before the slot is used, and M_b depends only on the earlier view, so P_b is uniform and independent of the past and of (s, B). So each world, looked at alone, is an honest run of the real system with an ideal vault.
2. *The two worlds show the adversary the same thing until F.* By induction over the adversary's actions. The genuine packet for a slot is (H, C, T (H || C) + B) in both worlds, because C, s and B are shared. A tag check depends only on the received bytes and on (s, B); it never touches the pad. So every tag check has the same outcome in both worlds, attempt counters and slot states evolve identically, and by A7 the feedback is identical. When a genuine packet is accepted, the receiver decrypts M_0 in one world and M_1 in the other, and by A6 nothing visible depends on which. So the adversary's view, and therefore its next action and its next pair of frames, are the same in both worlds.
3. *F is the same event in both worlds.* Until F occurs, the injected packets are identical in the two worlds (step 2), and whether one of them passes its tag check depends only on shared quantities. So F happens in both worlds or in neither, at the same moment.
4. *Bound.* Outside F the two views are identical. Hence the statistical distance between them is at most Pr[F], and Pr[F] <= Q / 2^128 by Claim 6, whose proof already covers adaptively chosen plaintexts and replays of genuine packets.

**Non-ideal vault.** Each world with the real vault is within delta of the same world with an ideal vault (Claim 7), which adds 2 * delta.

**Meaning.** Against an active adversary, secrecy is statistical with a stated error, not perfect. The spec's phrase "perfect secrecy" is accurate only for a passive adversary and delta = 0.

**Why F matters for secrecy and not only for authenticity.** If a modified ciphertext C + Delta passes the tag check, the receiver decrypts to M + Delta and then reveals, through the format check and through whatever the application does next, a function of M + Delta. Because the adversary chose Delta, this is information about M. The claim says nothing about how much is revealed after F; it only bounds the probability that F happens at all.

**Points a reviewer should check.** Step 1's independence claim when frames are chosen adaptively. Step 2's reliance on A6 and A7, which are strong: any visible difference in how the receiving application treats two different messages, before F, falls outside the claim. Whether "locked" and "already accepted" outcomes really are functions of public history alone in the final state machine.

## 4. What is not claimed or not proved

1. Nothing about the implementation. No code exists. Every claim is about the mathematical objects in the specification.
2. Nothing about entropy quality. A1 is assumed.
3. No protection once A3 fails. If two different packets are ever produced for one slot (rollback, clone, lost commit), the XOR of the two plaintext frames is revealed outright, and the two tags reveal T (X1 + X2), which is 128 linear equations on the seed.
3a. No integrity once A8 fails in the pad. The tag covers the header and ciphertext and is computed from s and B only. If the two copies of P differ in some bit, the packet still authenticates and the receiver accepts a frame that differs from what was sent in exactly that bit. A difference in s or B instead makes the slot fail authentication.
4. No bound once A4 fails. A receiver whose ledger is rolled back grants fresh attempts; Q is then unbounded by R.
5. No sender non-repudiation and no third-party verifiability: both endpoints hold the same keys.
6. No forward secrecy: the spec retains used pads on disk, so later theft of either vault decrypts all recorded traffic for that epoch.
7. No hiding of traffic existence, volume, timing, direction, epoch or slot index.
8. No availability. An adversary who can inject can make slots permanently unusable; an adversary who can drop can stop everything.
9. No composition statement in a formal framework (for example universal composability). Claims 5, 6 and 8 are stand-alone game-style bounds.

## 5. Which assumption protects which claim

| If this fails | Then |
|---|---|
| A1 (uniform, independent vault) | Every bound gains delta; delta may be unknowable |
| A2, A7 (no leakage beyond accept/reject) | Claims 5, 6, 8 have no stated bound |
| A3 (one packet per slot) | Claim 1 fails completely for the affected slots; Claim 4 weakens |
| A4 (attempt cap durable) | Claims 6 and 8 lose their numeric bound |
| A5 (honest endpoints, clean provisioning) | Everything |
| A6 (schedule and visible behavior independent of plaintext) | Claim 1 holds for contents but the schedule itself leaks; Claim 8 does not apply |
| A8 (identical vault copies) | Pad mismatch: wrong plaintext accepted as authentic. Seed or mask mismatch: slot unusable |

## 6. Possible reduction in key cost (not adopted)

The spec gives every slot its own Toeplitz seed (1072 bytes). The classical Wegman-Carter scheme instead keeps one secret hash function for many messages and spends only a fresh one-time mask per tag. Applied here, a direction would hold one seed s for the whole epoch and each slot would hold P and B only: 1040 secret bytes per slot instead of 2112, or about 1.02 secret bytes per payload byte instead of 2.07.

Why this is plausible: each tag T X + B with fresh B reveals nothing about T, so Claim 4 still holds per attempt. What changes is the multi-attempt analysis, because rejections on one slot now carry information about a key shared with every other slot. The literature has results for exactly this setting; section 7 records what was verified. This is a proposal for review under spec research question Q4. It is not part of the current argument, and adopting it would require rewriting Claims 5 and 6 and re-reviewing them.

## 7. Literature

See the "Literature verification" section of REVIEW_FINDINGS.md for the list of sources checked on 2026-12-01, what each was confirmed to say, and which claims above rest on them.
