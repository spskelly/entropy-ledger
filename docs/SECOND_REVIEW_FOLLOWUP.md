# Entropy Ledger: review of the v0.2 revisions

Date: 2026-12-01. Reviewed commit: `303cd09`, including corrections at `bfa8b4c`, compared with the previous review at `6013371`. Source line references below refer to this reviewed revision. The working tree was clean at the start.

## Assessment

The revisions substantially address the previous review. The major requirements now cover durable failed-attempt accounting, pad-copy integrity, cross-file epoch activation, rollback histories, burn-first construction, deterministic storage-fault testing, scoped installation tripwires and recovery-only locking. The provisional R decision and the hold on active-secrecy claims are reflected in v0.2.

I found no new High-severity design defect and no demonstrated break of the core cryptographic construction. There are remaining Medium proof and verification-specification defects below. In particular, the authentication proof needs a genuine-replay correction, and the new active-secrecy coupling needs to handle injections before a slot is used. These are gaps in the written proofs, not demonstrations that their numeric bounds are false.

The recorded D-20 exception permits TEST-only modelling without claiming that the human-review gate has passed. I would use that exception after correcting the model and test oracles below, or correct them as the first modelling task. Keep Claim 8 unadopted under D-21. There is no reason here to restart the design or reverse the settled R, entropy, timing or crash-tier decisions.

This pass was a document review with separate read-only cryptographic and state-machine checks. No application implementation, formal model, physical-entropy experiment or power-loss test exists in the reviewed checkout. This report does not supply those forms of assurance or authorize a new phase.

## Remaining findings

### RF-01: Medium - the authentication proof treats genuine replay as a forgery event

Evidence: `SECURITY_ARGUMENT.md:88`, `SECURITY_ARGUMENT.md:90`; compare the explicit replay exclusion at `SECURITY_ARGUMENT.md:78`.

Claim 5 forces every adversarial submission to reject, defines E_k as a submission that would have verified, and asserts Pr[E_k] <= 2^-128. The relay can instead submit the genuine packet it just observed. If that packet is checked, E_k has probability one. In the real execution it may also terminate the slot, whereas the forced execution rejects it and leaves different state.

The theorem concerns non-genuine packets, not every successful check. Its proof needs the same distinction.

Correction: preserve genuine-packet processing, including terminal transitions, in the forced experiment. Force rejection only for non-genuine submissions. Define E_k as an eligible MAC check on a non-genuine packet that would pass, and compare executions until the first such success. Distinguish actual checks from submissions discarded because a slot is terminal. If 'adversarial attempt' was intended to exclude replay, make that definition explicit and describe where legitimate replay is processed.

This affects the supported authentication argument, not only held Claim 8. Claim 8 at line 139 explicitly relies on Claim 6 already covering genuine replays. The correction should precede describing Claim 5 as fully reviewed for the stated interface.

### RF-02: Medium - the new coupling does not define complete runs for pre-send forgery

Evidence: `SECURITY_ARGUMENT.md:134`, `SECURITY_ARGUMENT.md:136`; allowed pre-injection at `THREAT_MODEL.md:40`.

The coupling defines each pad as P_b = M_b XOR C, where M_b is a frame supplied for that slot. An allowed adversary can submit a MAC-valid packet for an unused slot before the sender has selected any frame, and the sender may never use that slot. The receiver then needs its already-provisioned pad to decrypt, but the construction has no M_b with which to define it. Consequently step 1 has not established that each complete coupled world is distributed as a real run.

The first-bad-event approach can likely repair this without changing the bound. Couple histories only up to the first MAC-valid non-genuine check; assign pads lazily at legitimate sends, since before that event receiver processing has not consulted an unused pad. At the bad event, complete unused randomness consistently and allow the two real worlds to continue separately. State why these stopped histories have the correct marginals and why completions preserve them.

The revised parser-inclusive bad event, predetermined Q, and pre-bad-event leakage assumptions are improvements. Keep D-21's hold until this case and RF-01 are resolved. This pass does not reject the single-Q coefficient.

### RF-03: Medium - two model expectations are false as written

Evidence: `SPECIFICATION.md:169`, `SPECIFICATION.md:175`; `IMPLEMENTATION_PLAN.md:47`, `IMPLEMENTATION_PLAN.md:55`.

**Receiver rollback and S5.** S5 explicitly includes monotonic attempt counters, but the negative-control description says S5 keeps passing after receiver rollback. The trace `attempts=0 -> reserve -> attempts=1 -> restore -> attempts=0` already violates monotonicity. Current inbox uniqueness can keep passing, and a current counter-range check can keep passing; the whole S5 cannot.

Keep monotonicity. Name S5's temporal and state-local clauses separately, and specify which each negative control violates. Run/check the lifetime acceptance and MAC histories separately when necessary, so TLC stopping at the first counter decrease does not prevent collection of the desired rollback-and-repeat evidence.

**Wire values on the network.** The plan adds 'at most one distinct wire value per slot ever on the network'. A permitted attacker can mutate one ciphertext bit or inject another packet with the same public slot header. That assertion fails with perfectly correct endpoints. Qualify it as values emitted by legitimate sender construction/retry operations, as S2 already does. Retain adversarially modified values in the network model.

These are concrete model acceptance problems, not requests for stronger guarantees.

### RF-04: Medium - rejection tests still need slot-state preconditions

Evidence: `IMPLEMENTATION_PLAN.md:15`; `SPECIFICATION.md:244`; compare receiver eligibility at `SPECIFICATION.md:139`.

The revised table now correctly requires durable attempts for bad tags, but says 'exactly one' without limiting the requirement to eligible slots. After a slot is ACCEPTED, REJECTED_AUTHENTICATED_FORMAT or LOCKED, a structurally valid bad-tag submission must cause no additional MAC check or attempt increment. OPEN with count=R is also ineligible for a new check.

Correction: apply the bad-tag and authenticated-format rows only to OPEN slots with count<R at reservation. Add terminal/exhausted-slot cases explicitly: zero additional checks, zero attempt increments, no new inbox insertion; an exhausted OPEN slot may transition to LOCKED. Preserve the final in-flight Rth check as specified by the corrected recovery rule.

Also make P01's bypassed-integrity negative control a selected pad mutation known to preserve frame validity, such as the existing A-to-@ payload example. An arbitrary pad-bit change can invalidate type, length, UTF-8 or padding and need not reach the inbox. The import rejection requirement should still cover every selected P/S/B corruption case.

### RF-05: Medium - storage-fault success criteria cover sender burns but omit receiver durability

Evidence: `SPECIFICATION.md:237`, `SPECIFICATION.md:238`; `IMPLEMENTATION_PLAN.md:120`; receiver requirements at `SPECIFICATION.md:139` and `SPECIFICATION.md:141`.

The new deterministic fault layer is a useful correction, but its written acceptance condition is only that no committed burn is lost. A test at a receiver boundary can satisfy that condition while losing a committed attempt reservation or inbox/terminal transaction, since neither is a sender burn. The process-kill rows R04/R05 do not establish these properties under tier-2 storage faults.

Correction: state the receiver oracles too. Acknowledged attempt reservations must survive; a committed inbox/terminal transition must survive; an uncommitted transition must recover atomically with no external delivery. With rollback-prone fault settings, demonstrate loss of the attempt budget and replay acceptance against an external history, alongside sender reuse. Record persistence settings per connection used by these paths.

This is a test-coverage gap, not a claim that SQLite under the required configuration loses these transactions. The point is to make the harness detect a future receiver-specific configuration or ordering error rather than validate only the sender path.

### RF-06: Low - current status and historical rationale still conflict

Evidence: `IMPLEMENTATION_PLAN.md:31`, `IMPLEMENTATION_PLAN.md:42`; `REVIEW_FINDINGS.md:286`, `REVIEW_FINDINGS.md:288`, `REVIEW_FINDINGS.md:394`; `SPECIFICATION.md:152`, `SPECIFICATION.md:258`.

The plan still lists owner rulings, v0.2 amendments, document locations and the outside-review decision as pending, and its Phase 1 entry still requires Phase 0 exit without citing the D-20 exception. The findings say both that amendments have been applied and that none have been applied. These are operationally confusing now that D-20 explicitly authorizes a narrower path.

Correction: mark completed items complete and distinguish the remaining human-review gate from the recorded TEST-only exception. Mark older assessment text as historical or update its current-status summary. Do not ask the owner to decide the same matters again.

The spec also calls tier 1 'fully tested' at line 152. No such tests exist yet. Say 'required to be fully tested before the relevant implementation gate', and retain 'evidence pending' as current status. The threat model's after-import corruption OPEN item should match the explicit exclusion now in specification line 108.

## Smaller wording corrections

These do not undermine the new import-integrity requirement or constitute new protocol attacks:

- `SECURITY_ARGUMENT.md:154` and `THREAT_MODEL.md:66` still say seed corruption necessarily causes authentication failure. Flipping S's ignored last bit changes no tag at all; other changes can also leave a particular hash output unchanged. Say seed mismatches may fail authentication, and keep private package checks as the accidental-corruption control.
- `SPECIFICATION.md:158` says only a user resend can cause delivery after automatic retries stop. A packet already queued or delayed can still arrive without any resend. Distinguish initiating another send from eventual delivery of an existing packet.
- `SPECIFICATION.md:146` says the sender may keep spending pad on a locked slot. Retrying an existing packet spends no new pad. It may waste retry effort on that slot, or spend new slots that the receiver has also locked.
- `SPECIFICATION.md:28` prohibits any network-visible response, while `THREAT_MODEL.md:52` still uses SHOULD. Specify whether the MUST concerns protocol verification responses, distinguish transport acknowledgments and application messages, and align the supporting document. This does not establish timing resistance.
- `IMPLEMENTATION_PLAN.md:46` still requires the monotonic-cursor representation although specification line 124 and D-12 now make it optional. Model an abstract cursor if convenient, but state that the concrete representation is not thereby mandated.

## Previous findings: closure assessment

'Addressed' below means the requirement or limitation is now stated appropriately. It does not mean implementation evidence has been collected.

| Previous item | Current assessment |
|---|---|
| SR-01, bad-input accounting | Major contradiction fixed; finish eligibility cases under RF-04. |
| SR-02, pad-copy corruption | Addressed: identical-copy assumption, private checks, activation ordering, selected negative control and post-import exclusion. |
| SR-03, rollback histories | Histories added; fix S5 expectation under RF-03. |
| SR-04, sender properties | Addressed: single-transaction weakness and cloned-versus-shared-ledger distinction. |
| SR-05, durability evidence | Lost-seal example and VM-control overclaim fixed; add receiver persistence oracles under RF-05. |
| SR-06, active secrecy | Bad event, leakage assumptions and adoption hold fixed; coupling still needs RF-02. RF-01 identifies an additional earlier authentication-proof gap. |
| SR-07, hash prohibition | Addressed: information-theoretic universal hashing expressly permitted under theorem conditions. |
| SR-08, R recommendation | Addressed: 8 remains provisional, comparison against 256 is planned. |
| SR-09, copied directories | Addressed: cross-installation detection is distinguished from same-installation copies. |
| SR-10, recovery/liveness | Recovery-only final-attempt rule addressed; no demand for unbounded retries. Fix the queued-packet wording noted above. |
| SR-11, scope/format/gaps | Addressed: empty frames, fixed wire constants, epoch scope and delayed gap filling. |

## Verification and boundaries

Reviewed the six revised documents and their changes since `6013371`, with two independent read-only agent checks. Accepted the owner rulings as recorded in DECISION_LOG; this pass does not attempt to reconstruct the separate conversation in which they were made. No newly introduced mathematical error was found in the OTP/Toeplitz construction or capacity arithmetic.

Re-ran `& ./docs/review_checks.ps1` in PowerShell on the Windows desktop on 2026-12-01 at approximately 17:21 ET. It completed in under a second and passed all 7 tiny differences and 56 ordered distinct input pairs (n=3, t=2), the pad-only A-to-@ demonstration and arithmetic output. This does not test either proof gap above, full-format interoperability, durable state or physical entropy. No new numerical security or performance claim is inferred from it.

Exact rerun from the repository root: `powershell -NoProfile -NonInteractive -File docs/review_checks.ps1`. Expected runtime: a few seconds or less. Success: both PASS messages, arithmetic output and exit code 0. No network or state mutation. No broader tests exist to run. External literature was not re-audited in this pass; the findings here follow from the document definitions and explicit execution traces.

Only this follow-up report was added. The specification, supporting documents and check script were not modified. No phase was launched, and nothing was committed or pushed.
