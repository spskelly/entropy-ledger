------------------------------ MODULE Protocol ------------------------------
(*
 * Entropy Ledger - Phase 1 Formal Model (SPECIFICATION.md v0.3-draft, Section 9)
 *
 * Models pairwise asynchronous messaging with:
 *   - Two endpoints ("A", "B") and disjoint directional slot reserves
 *   - Epoch lifecycle: ABSENT -> STAGED <-> ABSENT -> ACTIVE -> RETIRED
 *   - Two-transaction sender (burn -> one-shot construct -> seal -> transmit)
 *     including uncertain commit outcomes and definitely-failed seals
 *   - Receiver attempt reservation -> one-shot MAC check -> accept/lock
 *     with recovery-only lock rule on OPEN slots with attempt_count = R
 *   - Serialized local epoch retirement (waits only on in-memory live ops)
 *   - Hostile network (inject, mutate, duplicate, reorder, drop)
 *   - Unrewound ghost histories for rollback and durability-loss controls
 *
 * Ideal-MAC abstraction: a packet is authentic iff it equals the exact
 * committed outbox packet for its slot (relies on S2: no emission before commit).
 *
 * All MUT_* constants are FALSE in the baseline specification; negative controls
 * enable a single documented mutation to verify the corresponding oracle fails.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    EPOCHS,                 \* Finite set of epoch IDs, e.g. {"E1"}
    DIRS,                   \* Subset of {0, 1}; 0 = A->B, 1 = B->A
    SLOTS,                  \* Finite set of slot indices, e.g. 0..1
    R,                      \* Max MAC verification attempts per receive slot (1..2)
    PAYLOADS,               \* Valid plaintext frames, e.g. {"M1", "M2"}
    MAX_RX_CRASHES,         \* Bound on receive-processing crashes for liveness (e.g. 1)
    ENABLE_IMPORT_RETIRE,   \* TRUE to explore full import/retire lifecycle; FALSE starts ACTIVE
    ENABLE_ADV_INJECT,      \* TRUE to allow adversary injections into network
    \* --- Negative-control mutation flags (all FALSE in baseline) ---
    MUT_SENDER_ROLLBACK,        \* Restore earlier durable sender snapshot
    MUT_RECEIVER_ROLLBACK,      \* Restore earlier durable receiver snapshot
    MUT_NO_TERMINAL_DISCARD,    \* Allow receiver to check terminal ACCEPTED slots
    MUT_NO_INBOX_UNIQUE,        \* Remove DB uniqueness check on inbox insert
    MUT_EMIT_BEFORE_COMMIT,     \* Transmit constructed packet before outbox seal commit
    MUT_CONSTRUCT_BEFORE_BURN,  \* Construct packet before committing BURNED
    MUT_VERIFY_BEFORE_RESERVE,  \* Perform MAC check before committing attempt reservation
    MUT_RECLAIM_INTERRUPTED_RES,\* Perform MAC check after crash without fresh reservation
    MUT_REUSE_CONSTRUCT_AUTH,   \* Do not consume one-shot construction authority
    MUT_NONATOMIC_ALLOC,        \* Two sender ops read FREE and unconditionally burn/construct
    MUT_CLONED_SENDER,          \* Second cloned sender instance allocates/constructs same slot
    MUT_SINGLE_TX_SENDER,       \* Construct before committing burn+seal together, then crash
    MUT_LOST_BURN,              \* Tier-2 durability loss reverts committed BURNED -> FREE
    MUT_LOST_RESERVATION,       \* Tier-2 durability loss decrements committed rxAttempts
    MUT_UNBOUNDED_RX_CRASHES    \* Remove crash bound on receive processing (breaks liveness)

ASSUME R \in Nat /\ R >= 1
ASSUME DIRS \subseteq {0, 1}

Endpoints == {"A", "B"}
SenderOf(d)   == IF d = 0 THEN "A" ELSE "B"
ReceiverOf(d) == IF d = 0 THEN "B" ELSE "A"

SlotId == EPOCHS \X DIRS \X SLOTS
NONE == "NONE"
NoSlot == <<"NONE", 99, 99>>

\* Wire packet record under ideal-MAC abstraction
LegitPkt(s, m) == [slot |-> s, payload |-> m, forged |-> FALSE]
ForgedPkt(s)   == [slot |-> s, payload |-> "BAD", forged |-> TRUE]
NoPkt          == [slot |-> NoSlot, payload |-> NONE, forged |-> FALSE]
AllPackets     == {LegitPkt(s, m) : s \in SlotId, m \in PAYLOADS}
                  \cup {ForgedPkt(s) : s \in SlotId}

VARIABLES
    \* --- Durable state ---
    epochStatus,    \* [Endpoints \X EPOCHS -> {"ABSENT", "STAGED", "ACTIVE", "RETIRED"}]
    txState,        \* [SlotId -> {"FREE", "BURNED", "SEALED"}]
    txOwner,        \* [SlotId -> {"NONE", "LIVE", "STALE", "CLONE"}]
    outbox,         \* [SlotId -> {NONE} \cup AllPackets]
    rxAttempts,     \* [SlotId -> 0..R]
    rxState,        \* [SlotId -> {"OPEN", "ACCEPTED", "REJECTED_AUTHENTICATED_FORMAT", "LOCKED"}]
    inboxCount,     \* [SlotId -> 0..2] (bag/count representation so duplicates are expressible)
    inboxPayload,   \* [SlotId -> {NONE} \cup PAYLOADS]

    \* --- Volatile in-memory state (cleared on endpoint crash) ---
    \* liveTx[s]: [phase |-> "NONE" | "AUTH" | "BUILT" | "SINGLE_TX" | "PRE_BURN",
    \*             payload |-> NONE | PAYLOADS,
    \*             op |-> "NONE" | "OP1" | "OP2"]
    liveTx,
    \* liveRx[s]: [phase |-> "NONE" | "AUTH" | "PASS" | "FAIL",
    \*             pkt |-> NONE | AllPackets]
    liveRx,

    \* --- Network (set models arbitrary drop, delay, reorder, duplication) ---
    network,

    \* --- Unrewound ghost histories (verification instruments; never rewound) ---
    histConstructions,      \* [SlotId -> 0..2] count of construction events
    histConstructedPkt,     \* [SlotId -> {NONE} \cup AllPackets] first constructed packet
    histSeals,              \* [SlotId -> 0..2] count of seal events
    histSealMatches,        \* BOOLEAN: every seal matched its constructed bytes
    histEmittedLegit,       \* SUBSET AllPackets: packets ever emitted by legitimate sender
    histAccepts,            \* [SlotId -> 0..2] lifetime committed acceptances
    histMacChecks,          \* [SlotId -> 0..(R+1)] lifetime MAC checks
    histEverTerminal,       \* [SlotId -> BOOLEAN] slot ever entered terminal state
    histPostTerminalCheck,  \* BOOLEAN: MAC check occurred after slot became terminal
    histDelivered,          \* [SlotId -> BOOLEAN] external delivery occurred
    rxCrashCount,           \* Nat: number of crashes interrupting a live receive op

    \* --- Snapshots & fault tracking for rollback / clone / non-atomic controls ---
    txSnap,                 \* Saved durable sender snapshot for MUT_SENDER_ROLLBACK
    rxSnap,                 \* Saved durable receiver snapshot for MUT_RECEIVER_ROLLBACK
    hasTxSnap,              \* BOOLEAN
    hasRxSnap,              \* BOOLEAN
    cloneUsed,              \* [SlotId -> BOOLEAN] for MUT_CLONED_SENDER
    nonAtomicRead,          \* [SlotId -> BOOLEAN] second op read FREE for MUT_NONATOMIC_ALLOC
    lastStep                \* Tag describing the action taken (for step-property checks)

vars == <<
    epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
    inboxCount, inboxPayload, liveTx, liveRx, network,
    histConstructions, histConstructedPkt, histSeals, histSealMatches,
    histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
    histPostTerminalCheck, histDelivered, rxCrashCount,
    txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead, lastStep
>>

NoTxOp == [phase |-> "NONE", payload |-> NONE, op |-> "NONE"]
NoRxOp == [phase |-> "NONE", pkt |-> NoPkt]

Cap2(n) == IF n >= 2 THEN 2 ELSE n
CapR(n) == IF n >= R + 1 THEN R + 1 ELSE n

\* Helper: genuine packet under ideal-MAC abstraction tied to committed outbox
IsGenuine(pkt) ==
    /\ pkt \in AllPackets
    /\ ~pkt.forged
    /\ outbox[pkt.slot] # NoPkt
    /\ outbox[pkt.slot] = pkt

\* Helper: is any in-memory live operation active on endpoint ep for epoch e?
HasLiveTxFor(ep, e) ==
    \E s \in SlotId : s[1] = e /\ SenderOf(s[2]) = ep /\ liveTx[s].phase # "NONE"

HasLiveRxFor(ep, e) ==
    \E s \in SlotId : s[1] = e /\ ReceiverOf(s[2]) = ep /\ liveRx[s].phase # "NONE"

\* Next unused slot policy (slot indices allocated in ascending order per (e, d))
IsNextFreeSlot(s) ==
    /\ txState[s] = "FREE"
    /\ \A i \in SLOTS : i < s[3] => txState[<<s[1], s[2], i>>] # "FREE"

\* ============================================================================
\* Initial State
\* ============================================================================
Init ==
    /\ epochStatus = [ep_e \in Endpoints \X EPOCHS |->
                        IF ENABLE_IMPORT_RETIRE THEN "ABSENT" ELSE "ACTIVE"]
    /\ txState = [s \in SlotId |-> "FREE"]
    /\ txOwner = [s \in SlotId |-> "NONE"]
    /\ outbox  = [s \in SlotId |-> NoPkt]
    /\ rxAttempts = [s \in SlotId |-> 0]
    /\ rxState = [s \in SlotId |-> "OPEN"]
    /\ inboxCount = [s \in SlotId |-> 0]
    /\ inboxPayload = [s \in SlotId |-> NONE]
    /\ liveTx = [s \in SlotId |-> NoTxOp]
    /\ liveRx = [s \in SlotId |-> NoRxOp]
    /\ network = {}
    /\ histConstructions = [s \in SlotId |-> 0]
    /\ histConstructedPkt = [s \in SlotId |-> NoPkt]
    /\ histSeals = [s \in SlotId |-> 0]
    /\ histSealMatches = TRUE
    /\ histEmittedLegit = {}
    /\ histAccepts = [s \in SlotId |-> 0]
    /\ histMacChecks = [s \in SlotId |-> 0]
    /\ histEverTerminal = [s \in SlotId |-> FALSE]
    /\ histPostTerminalCheck = FALSE
    /\ histDelivered = [s \in SlotId |-> FALSE]
    /\ rxCrashCount = 0
    /\ txSnap = [txState |-> [s \in SlotId |-> "FREE"],
                 txOwner |-> [s \in SlotId |-> "NONE"],
                 outbox  |-> [s \in SlotId |-> NoPkt]]
    /\ rxSnap = [rxAttempts   |-> [s \in SlotId |-> 0],
                 rxState      |-> [s \in SlotId |-> "OPEN"],
                 inboxCount   |-> [s \in SlotId |-> 0],
                 inboxPayload |-> [s \in SlotId |-> NONE]]
    /\ hasTxSnap = FALSE
    /\ hasRxSnap = FALSE
    /\ cloneUsed = [s \in SlotId |-> FALSE]
    /\ nonAtomicRead = [s \in SlotId |-> FALSE]
    /\ lastStep = [kind |-> "INIT", slot |-> NoSlot, pkt |-> NoPkt]

\* ============================================================================
\* Epoch Lifecycle Actions (TR-09, TR-11, D-24, AM-27, AM-29, AM-36, AM-37)
\* ============================================================================

StageEpoch(ep, e) ==
    /\ ENABLE_IMPORT_RETIRE
    /\ epochStatus[<<ep, e>>] = "ABSENT"
    /\ epochStatus' = [epochStatus EXCEPT ![<<ep, e>>] = "STAGED"]
    /\ lastStep' = [kind |-> "STAGE_EPOCH", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<txState, txOwner, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Cleanup / replace a never-activated STAGED package (AM-37)
CleanStagedEpoch(ep, e) ==
    /\ ENABLE_IMPORT_RETIRE
    /\ epochStatus[<<ep, e>>] = "STAGED"
    /\ epochStatus' = [epochStatus EXCEPT ![<<ep, e>>] = "ABSENT"]
    /\ lastStep' = [kind |-> "CLEAN_STAGED", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<txState, txOwner, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

ActivateEpoch(ep, e) ==
    /\ ENABLE_IMPORT_RETIRE
    /\ epochStatus[<<ep, e>>] = "STAGED"
    /\ epochStatus' = [epochStatus EXCEPT ![<<ep, e>>] = "ACTIVE"]
    /\ lastStep' = [kind |-> "ACTIVATE_EPOCH", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<txState, txOwner, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Serialized local retirement (D-24 option a, AM-36):
\* Waits ONLY on in-memory live operations (liveTx/liveRx), NEVER on durable BURNED/OPEN rows.
RetireEpoch(ep, e) ==
    /\ ENABLE_IMPORT_RETIRE
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ ~HasLiveTxFor(ep, e)
    /\ ~HasLiveRxFor(ep, e)
    /\ epochStatus' = [epochStatus EXCEPT ![<<ep, e>>] = "RETIRED"]
    /\ lastStep' = [kind |-> "RETIRE_EPOCH", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<txState, txOwner, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* ============================================================================
\* Sender Actions (Section 7.1, D-22, D-24, AM-24, AM-37)
\* ============================================================================

\* Step 2: Durable burn commits cleanly and mints one-shot construction authority
SenderBurn(s) ==
    LET ep == SenderOf(s[2])
        e  == s[1]
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ IsNextFreeSlot(s)
    /\ liveTx[s].phase = "NONE"
    /\ ~HasLiveTxFor(ep, e)     \* Serialized sender allocation within endpoint
    /\ txState' = [txState EXCEPT ![s] = "BURNED"]
    /\ txOwner' = [txOwner EXCEPT ![s] = "LIVE"]
    /\ liveTx'  = [liveTx  EXCEPT ![s] = [phase |-> "AUTH", payload |-> NONE, op |-> "OP1"]]
    /\ lastStep' = [kind |-> "SENDER_BURN", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, outbox, rxAttempts, rxState, inboxCount, inboxPayload,
                   liveRx, network, histConstructions, histConstructedPkt, histSeals,
                   histSealMatches, histEmittedLegit, histAccepts, histMacChecks,
                   histEverTerminal, histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Uncertain burn: burn committed on disk, caller got error -> NO construction authority minted
SenderBurnUncertain(s) ==
    LET ep == SenderOf(s[2])
        e  == s[1]
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ IsNextFreeSlot(s)
    /\ liveTx[s].phase = "NONE"
    /\ ~HasLiveTxFor(ep, e)
    /\ txState' = [txState EXCEPT ![s] = "BURNED"]
    /\ txOwner' = [txOwner EXCEPT ![s] = "STALE"]
    /\ lastStep' = [kind |-> "SENDER_BURN_UNCERTAIN", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, outbox, rxAttempts, rxState, inboxCount, inboxPayload,
                   liveTx, liveRx, network, histConstructions, histConstructedPkt, histSeals,
                   histSealMatches, histEmittedLegit, histAccepts, histMacChecks,
                   histEverTerminal, histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Step 3: Consume one-shot construction authority and construct packet from secrets
SenderConstruct(s, m) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, m)
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ liveTx[s].phase = "AUTH"
    /\ liveTx' = [liveTx EXCEPT ![s] =
                    [phase |-> IF MUT_REUSE_CONSTRUCT_AUTH THEN "AUTH" ELSE "BUILT",
                     payload |-> m,
                     op |-> liveTx[s].op]]
    /\ histConstructions' = [histConstructions EXCEPT ![s] = Cap2(@ + 1)]
    /\ histConstructedPkt' = [histConstructedPkt EXCEPT
                                ![s] = IF @ = NoPkt THEN pkt ELSE @]
    /\ lastStep' = [kind |-> "SENDER_CONSTRUCT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveRx, network,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* Step 4: Durable seal commits exact constructed wire bytes into outbox
SenderSeal(s) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, liveTx[s].payload)
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ txState[s] = "BURNED"
    /\ txOwner[s] = "LIVE"
    /\ liveTx[s].phase = "BUILT"
    /\ txState' = [txState EXCEPT ![s] = "SEALED"]
    /\ txOwner' = [txOwner EXCEPT ![s] = "NONE"]
    /\ outbox'  = [outbox  EXCEPT ![s] = pkt]
    /\ liveTx'  = [liveTx  EXCEPT ![s] = NoTxOp]
    /\ histSeals' = [histSeals EXCEPT ![s] = Cap2(@ + 1)]
    /\ histSealMatches' = (histSealMatches /\ histConstructedPkt[s] = pkt)
    /\ lastStep' = [kind |-> "SENDER_SEAL", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, rxAttempts, rxState, inboxCount, inboxPayload,
                   liveRx, network, histConstructions, histConstructedPkt,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Definitely-failed seal (e.g. SQLITE_FULL): discard in-memory bytes, abandon BURNED slot (AM-37)
SenderSealFailAbandon(s) ==
    /\ liveTx[s].phase = "BUILT"
    /\ txOwner' = [txOwner EXCEPT ![s] = "STALE"]
    /\ liveTx'  = [liveTx  EXCEPT ![s] = NoTxOp]
    /\ lastStep' = [kind |-> "SENDER_SEAL_FAIL", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, liveRx, network, histConstructions, histConstructedPkt,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* Step 5: Transmit or retry committed outbox packet (only while epoch ACTIVE, D-24)
SenderTransmit(s) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == outbox[s]
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ txState[s] = "SEALED"
    /\ pkt # NoPkt
    /\ network' = network \cup {pkt}
    /\ histEmittedLegit' = histEmittedLegit \cup {pkt}
    /\ lastStep' = [kind |-> "SENDER_TRANSMIT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histAccepts, histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* ============================================================================
\* Receiver Actions (Section 7.2, D-24, AM-20, AM-41)
\* ============================================================================

\* Step 2: Durable attempt reservation mints one-shot receive-check authority
ReceiverReserve(s, pkt) ==
    LET ep == ReceiverOf(s[2])
        e  == s[1]
    IN
    /\ pkt \in network
    /\ pkt.slot = s
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ ~HasLiveRxFor(ep, e)     \* Single receiver worker (D-06)
    /\ IF MUT_NO_TERMINAL_DISCARD
       THEN rxState[s] \in {"OPEN", "ACCEPTED"}
       ELSE rxState[s] = "OPEN"
    /\ rxAttempts[s] < R
    /\ rxAttempts' = [rxAttempts EXCEPT ![s] = @ + 1]
    /\ liveRx' = [liveRx EXCEPT ![s] = [phase |-> "AUTH", pkt |-> pkt]]
    /\ lastStep' = [kind |-> "RX_RESERVE", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxState, inboxCount,
                   inboxPayload, liveTx, network, histConstructions, histConstructedPkt,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* Step 3: Consume one-shot receive-check authority and perform ideal-MAC check
ReceiverMacCheck(s) ==
    LET ep  == ReceiverOf(s[2])
        e   == s[1]
        pkt == liveRx[s].pkt
        ok  == IsGenuine(pkt)
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ liveRx[s].phase = "AUTH"
    /\ liveRx' = [liveRx EXCEPT ![s] = [phase |-> IF ok THEN "PASS" ELSE "FAIL", pkt |-> pkt]]
    /\ histMacChecks' = [histMacChecks EXCEPT ![s] = CapR(@ + 1)]
    /\ histPostTerminalCheck' = (histPostTerminalCheck \/ histEverTerminal[s])
    /\ lastStep' = [kind |-> "RX_MAC_CHECK", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histEverTerminal, histDelivered,
                   rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Step 3 (failure outcome): keep OPEN if attempts < R, else transition to LOCKED
ReceiverHandleBadMac(s) ==
    LET ep == ReceiverOf(s[2])
        e  == s[1]
        nowLocked == (rxAttempts[s] = R /\ rxState[s] = "OPEN")
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ liveRx[s].phase = "FAIL"
    /\ rxState' = [rxState EXCEPT ![s] = IF nowLocked THEN "LOCKED" ELSE @]
    /\ histEverTerminal' = [histEverTerminal EXCEPT ![s] = (@ \/ nowLocked)]
    /\ liveRx' = [liveRx EXCEPT ![s] = NoRxOp]
    /\ lastStep' = [kind |-> "RX_FAIL_OUTCOME", slot |-> s, pkt |-> liveRx[s].pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, inboxCount,
                   inboxPayload, liveTx, network, histConstructions, histConstructedPkt,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Step 4 (pass outcome): atomically insert inbox row (enforcing uniqueness unless mutated) & mark ACCEPTED
ReceiverAccept(s) ==
    LET ep  == ReceiverOf(s[2])
        e   == s[1]
        pkt == liveRx[s].pkt
        canInsert == (MUT_NO_INBOX_UNIQUE \/ inboxCount[s] = 0)
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ liveRx[s].phase = "PASS"
    /\ rxState' = [rxState EXCEPT ![s] = "ACCEPTED"]
    /\ inboxCount' = [inboxCount EXCEPT ![s] = IF canInsert THEN Cap2(@ + 1) ELSE @]
    /\ inboxPayload' = [inboxPayload EXCEPT ![s] = IF canInsert THEN pkt.payload ELSE @]
    /\ histAccepts' = [histAccepts EXCEPT ![s] = IF canInsert THEN Cap2(@ + 1) ELSE @]
    /\ histEverTerminal' = [histEverTerminal EXCEPT ![s] = TRUE]
    /\ liveRx' = [liveRx EXCEPT ![s] = NoRxOp]
    /\ lastStep' = [kind |-> "RX_ACCEPT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, liveTx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histMacChecks, histPostTerminalCheck, histDelivered,
                   rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* Step 5 / Step 2: Recovery-only lock rule on unowned OPEN slot at attempt_count = R
ReceiverLockExhausted(s) ==
    LET ep == ReceiverOf(s[2])
        e  == s[1]
    IN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ rxState[s] = "OPEN"
    /\ rxAttempts[s] = R
    /\ liveRx[s].phase = "NONE"
    /\ rxState' = [rxState EXCEPT ![s] = "LOCKED"]
    /\ histEverTerminal' = [histEverTerminal EXCEPT ![s] = TRUE]
    /\ lastStep' = [kind |-> "RX_LOCK_EXHAUSTED", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* External application delivery (only after durable inbox commit, S9)
AppDeliver(s) ==
    /\ inboxCount[s] >= 1
    /\ ~histDelivered[s]
    /\ histDelivered' = [histDelivered EXCEPT ![s] = TRUE]
    /\ lastStep' = [kind |-> "APP_DELIVER", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, rxCrashCount, txSnap, rxSnap, hasTxSnap,
                   hasRxSnap, cloneUsed, nonAtomicRead>>

\* ============================================================================
\* Crash & Adversary Network Actions
\* ============================================================================

\* Endpoint crash clears all volatile liveTx/liveRx operations and rotates process_token
EndpointCrash(ep) ==
    LET hadLiveTx == \E s \in SlotId : SenderOf(s[2]) = ep /\ liveTx[s].phase # "NONE"
        hadLiveRx == \E s \in SlotId : ReceiverOf(s[2]) = ep /\ liveRx[s].phase # "NONE"
    IN
    /\ (hadLiveTx \/ hadLiveRx)
    /\ (hadLiveRx => (MUT_UNBOUNDED_RX_CRASHES \/ rxCrashCount < MAX_RX_CRASHES))
    /\ liveTx' = [s \in SlotId |-> IF SenderOf(s[2]) = ep THEN NoTxOp ELSE liveTx[s]]
    /\ txOwner' = [s \in SlotId |->
                    IF SenderOf(s[2]) = ep /\ txOwner[s] = "LIVE"
                    THEN "STALE" ELSE txOwner[s]]
    /\ liveRx' = [s \in SlotId |-> IF ReceiverOf(s[2]) = ep THEN NoRxOp ELSE liveRx[s]]
    /\ rxCrashCount' = IF hadLiveRx /\ ~MUT_UNBOUNDED_RX_CRASHES
                       THEN rxCrashCount + 1 ELSE rxCrashCount
    /\ lastStep' = [kind |-> "CRASH", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, outbox, rxAttempts, rxState, inboxCount,
                   inboxPayload, network, histConstructions, histConstructedPkt,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* Adversary injects a forged/mutated packet for any slot
AdversaryInject(s) ==
    /\ ENABLE_ADV_INJECT
    /\ ForgedPkt(s) \notin network
    /\ network' = network \cup {ForgedPkt(s)}
    /\ lastStep' = [kind |-> "ADV_INJECT", slot |-> s, pkt |-> ForgedPkt(s)]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* ============================================================================
\* Negative-Control Mutation Actions (inactive unless MUT_* = TRUE)
\* ============================================================================

\* 1. Sender rollback (take snapshot of durable sender state, later restore it)
MutTakeTxSnap ==
    /\ MUT_SENDER_ROLLBACK
    /\ ~hasTxSnap
    /\ txSnap' = [txState |-> txState, txOwner |-> txOwner, outbox |-> outbox]
    /\ hasTxSnap' = TRUE
    /\ lastStep' = [kind |-> "MUT_TX_SNAP", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   rxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

MutRestoreTxSnap ==
    /\ MUT_SENDER_ROLLBACK
    /\ hasTxSnap
    /\ txState # txSnap.txState
    /\ txState' = txSnap.txState
    /\ txOwner' = [s \in SlotId |-> IF txSnap.txOwner[s] = "LIVE" THEN "STALE" ELSE txSnap.txOwner[s]]
    /\ outbox'  = txSnap.outbox
    /\ liveTx'  = [s \in SlotId |-> NoTxOp]
    /\ lastStep' = [kind |-> "MUT_SENDER_ROLLBACK", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, rxAttempts, rxState, inboxCount, inboxPayload,
                   liveRx, network, histConstructions, histConstructedPkt,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* 2. Receiver rollback (take snapshot of durable receiver state, later restore it)
MutTakeRxSnap ==
    /\ MUT_RECEIVER_ROLLBACK
    /\ ~hasRxSnap
    /\ rxSnap' = [rxAttempts |-> rxAttempts, rxState |-> rxState,
                  inboxCount |-> inboxCount, inboxPayload |-> inboxPayload]
    /\ hasRxSnap' = TRUE
    /\ lastStep' = [kind |-> "MUT_RX_SNAP", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, hasTxSnap, cloneUsed, nonAtomicRead>>

MutRestoreRxSnap ==
    /\ MUT_RECEIVER_ROLLBACK
    /\ hasRxSnap
    /\ (rxAttempts # rxSnap.rxAttempts \/ rxState # rxSnap.rxState)
    /\ rxAttempts'   = rxSnap.rxAttempts
    /\ rxState'      = rxSnap.rxState
    /\ inboxCount'   = rxSnap.inboxCount
    /\ inboxPayload' = rxSnap.inboxPayload
    /\ liveRx'       = [s \in SlotId |-> NoRxOp]
    /\ lastStep' = [kind |-> "MUT_RECEIVER_ROLLBACK", slot |-> NoSlot, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, liveTx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* 3. Emit before outbox commit
MutEmitBeforeCommit(s) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, liveTx[s].payload)
    IN
    /\ MUT_EMIT_BEFORE_COMMIT
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ liveTx[s].phase = "BUILT"
    /\ outbox[s] = NoPkt
    /\ network' = network \cup {pkt}
    /\ histEmittedLegit' = histEmittedLegit \cup {pkt}
    /\ lastStep' = [kind |-> "SENDER_TRANSMIT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histAccepts, histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* 4. Construct before burn commit (then crash leaves slot FREE)
MutConstructBeforeBurn(s, m) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, m)
    IN
    /\ MUT_CONSTRUCT_BEFORE_BURN
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ IsNextFreeSlot(s)
    /\ liveTx[s].phase = "NONE"
    /\ liveTx' = [liveTx EXCEPT ![s] = [phase |-> "PRE_BURN", payload |-> m, op |-> "OP1"]]
    /\ histConstructions' = [histConstructions EXCEPT ![s] = Cap2(@ + 1)]
    /\ histConstructedPkt' = [histConstructedPkt EXCEPT ![s] = IF @ = NoPkt THEN pkt ELSE @]
    /\ lastStep' = [kind |-> "MUT_CONSTRUCT_BEFORE_BURN", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveRx, network,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* 5. Verification before reservation
MutVerifyBeforeReserve(s, pkt) ==
    LET ep == ReceiverOf(s[2])
        e  == s[1]
        ok == IsGenuine(pkt)
    IN
    /\ MUT_VERIFY_BEFORE_RESERVE
    /\ pkt \in network
    /\ pkt.slot = s
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ rxState[s] = "OPEN"
    /\ rxAttempts[s] < R
    /\ liveRx[s].phase = "NONE"
    /\ histMacChecks' = [histMacChecks EXCEPT ![s] = CapR(@ + 1)]
    /\ histPostTerminalCheck' = (histPostTerminalCheck \/ histEverTerminal[s])
    /\ liveRx' = [liveRx EXCEPT ![s] = [phase |-> IF ok THEN "PASS" ELSE "FAIL", pkt |-> pkt]]
    /\ lastStep' = [kind |-> "RX_MAC_CHECK_UNRESERVED", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histEverTerminal, histDelivered,
                   rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* 6. Reclaim interrupted reservation after crash (verify without fresh reservation)
MutReclaimInterruptedRes(s, pkt) ==
    LET ep == ReceiverOf(s[2])
        e  == s[1]
        ok == IsGenuine(pkt)
    IN
    /\ MUT_RECLAIM_INTERRUPTED_RES
    /\ pkt \in network
    /\ pkt.slot = s
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ rxState[s] = "OPEN"
    /\ rxAttempts[s] > 0
    /\ liveRx[s].phase = "NONE"
    /\ histMacChecks[s] < rxAttempts[s]  \* An earlier reservation was interrupted!
    /\ histMacChecks' = [histMacChecks EXCEPT ![s] = CapR(@ + 1)]
    /\ histPostTerminalCheck' = (histPostTerminalCheck \/ histEverTerminal[s])
    /\ liveRx' = [liveRx EXCEPT ![s] = [phase |-> IF ok THEN "PASS" ELSE "FAIL", pkt |-> pkt]]
    /\ lastStep' = [kind |-> "RX_MAC_CHECK_RECLAIMED", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histEverTerminal, histDelivered,
                   rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* 7. Non-atomic allocation (second concurrent op reads FREE, then writes unconditionally)
MutNonAtomicRead(s) ==
    LET ep == SenderOf(s[2])
        e  == s[1]
    IN
    /\ MUT_NONATOMIC_ALLOC
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ txState[s] = "FREE"
    /\ ~nonAtomicRead[s]
    /\ nonAtomicRead' = [nonAtomicRead EXCEPT ![s] = TRUE]
    /\ lastStep' = [kind |-> "MUT_NONATOMIC_READ", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed>>

MutNonAtomicWriteAndConstruct(s, m) ==
    LET pkt == LegitPkt(s, m)
    IN
    /\ MUT_NONATOMIC_ALLOC
    /\ nonAtomicRead[s]
    /\ txState[s] # "FREE"   \* First op already burned it; unconditional write proceeds!
    /\ nonAtomicRead' = [nonAtomicRead EXCEPT ![s] = FALSE]
    /\ histConstructions' = [histConstructions EXCEPT ![s] = Cap2(@ + 1)]
    /\ histConstructedPkt' = [histConstructedPkt EXCEPT ![s] = IF @ = NoPkt THEN pkt ELSE @]
    /\ lastStep' = [kind |-> "MUT_NONATOMIC_CONSTRUCT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed>>

\* 8. Cloned sender ledger (second independent instance allocates/constructs same slot)
MutClonedSenderConstruct(s, m) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, m)
    IN
    /\ MUT_CLONED_SENDER
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ ~cloneUsed[s]
    /\ cloneUsed' = [cloneUsed EXCEPT ![s] = TRUE]
    /\ histConstructions' = [histConstructions EXCEPT ![s] = Cap2(@ + 1)]
    /\ histConstructedPkt' = [histConstructedPkt EXCEPT ![s] = IF @ = NoPkt THEN pkt ELSE @]
    /\ lastStep' = [kind |-> "MUT_CLONE_CONSTRUCT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveTx, liveRx, network,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   nonAtomicRead>>

\* 9. Single-transaction sender (construct in memory before any commit; crash frees slot)
MutSingleTxConstruct(s, m) ==
    LET ep  == SenderOf(s[2])
        e   == s[1]
        pkt == LegitPkt(s, m)
    IN
    /\ MUT_SINGLE_TX_SENDER
    /\ epochStatus[<<ep, e>>] = "ACTIVE"
    /\ IsNextFreeSlot(s)
    /\ liveTx[s].phase = "NONE"
    /\ liveTx' = [liveTx EXCEPT ![s] = [phase |-> "SINGLE_TX", payload |-> m, op |-> "OP1"]]
    /\ histConstructions' = [histConstructions EXCEPT ![s] = Cap2(@ + 1)]
    /\ histConstructedPkt' = [histConstructedPkt EXCEPT ![s] = IF @ = NoPkt THEN pkt ELSE @]
    /\ lastStep' = [kind |-> "MUT_SINGLE_TX_CONSTRUCT", slot |-> s, pkt |-> pkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxAttempts, rxState,
                   inboxCount, inboxPayload, liveRx, network,
                   histSeals, histSealMatches, histEmittedLegit, histAccepts,
                   histMacChecks, histEverTerminal, histPostTerminalCheck,
                   histDelivered, rxCrashCount, txSnap, rxSnap, hasTxSnap, hasRxSnap,
                   cloneUsed, nonAtomicRead>>

\* 10. Lost committed burn (durability failure reverts BURNED -> FREE)
MutLostBurn(s) ==
    /\ MUT_LOST_BURN
    /\ txState[s] = "BURNED"
    /\ txState' = [txState EXCEPT ![s] = "FREE"]
    /\ txOwner' = [txOwner EXCEPT ![s] = "NONE"]
    /\ liveTx'  = [liveTx  EXCEPT ![s] = NoTxOp]
    /\ lastStep' = [kind |-> "MUT_LOST_BURN", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, outbox, rxAttempts, rxState, inboxCount, inboxPayload,
                   liveRx, network, histConstructions, histConstructedPkt, histSeals,
                   histSealMatches, histEmittedLegit, histAccepts, histMacChecks,
                   histEverTerminal, histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* 11. Lost committed reservation (durability failure decrements rxAttempts by 1)
MutLostReservation(s) ==
    /\ MUT_LOST_RESERVATION
    /\ rxState[s] = "OPEN"
    /\ rxAttempts[s] > 0
    /\ liveRx[s].phase = "NONE"
    /\ rxAttempts' = [rxAttempts EXCEPT ![s] = @ - 1]
    /\ lastStep' = [kind |-> "MUT_LOST_RESERVATION", slot |-> s, pkt |-> NoPkt]
    /\ UNCHANGED <<epochStatus, txState, txOwner, outbox, rxState, inboxCount,
                   inboxPayload, liveTx, liveRx, network,
                   histConstructions, histConstructedPkt, histSeals, histSealMatches,
                   histEmittedLegit, histAccepts, histMacChecks, histEverTerminal,
                   histPostTerminalCheck, histDelivered, rxCrashCount,
                   txSnap, rxSnap, hasTxSnap, hasRxSnap, cloneUsed, nonAtomicRead>>

\* ============================================================================
\* Next-State Relation
\* ============================================================================
Next ==
    \/ \E ep \in Endpoints, e \in EPOCHS :
        \/ StageEpoch(ep, e)
        \/ CleanStagedEpoch(ep, e)
        \/ ActivateEpoch(ep, e)
        \/ RetireEpoch(ep, e)
    \/ \E s \in SlotId :
        \/ SenderBurn(s)
        \/ SenderBurnUncertain(s)
        \/ \E m \in PAYLOADS : SenderConstruct(s, m)
        \/ SenderSeal(s)
        \/ SenderSealFailAbandon(s)
        \/ SenderTransmit(s)
        \/ \E pkt \in network : ReceiverReserve(s, pkt)
        \/ ReceiverMacCheck(s)
        \/ ReceiverHandleBadMac(s)
        \/ ReceiverAccept(s)
        \/ ReceiverLockExhausted(s)
        \/ AppDeliver(s)
        \/ AdversaryInject(s)
        \* Mutations (all gated by MUT_* constants)
        \/ MutEmitBeforeCommit(s)
        \/ \E m \in PAYLOADS : MutConstructBeforeBurn(s, m)
        \/ \E pkt \in network : MutVerifyBeforeReserve(s, pkt)
        \/ \E pkt \in network : MutReclaimInterruptedRes(s, pkt)
        \/ MutNonAtomicRead(s)
        \/ \E m \in PAYLOADS : MutNonAtomicWriteAndConstruct(s, m)
        \/ \E m \in PAYLOADS : MutClonedSenderConstruct(s, m)
        \/ \E m \in PAYLOADS : MutSingleTxConstruct(s, m)
        \/ MutLostBurn(s)
        \/ MutLostReservation(s)
    \/ \E ep \in Endpoints : EndpointCrash(ep)
    \/ MutTakeTxSnap
    \/ MutRestoreTxSnap
    \/ MutTakeRxSnap
    \/ MutRestoreRxSnap

Spec == Init /\ [][Next]_vars

\* Fair specification for conditional liveness checks
ReceiverReserveAny(s) == \E pkt \in network : ReceiverReserve(s, pkt)

FairSpec ==
    Spec
    /\ \A s \in SlotId :
        /\ WF_vars(SenderTransmit(s))
        /\ WF_vars(ReceiverReserveAny(s))
        /\ WF_vars(ReceiverMacCheck(s))
        /\ WF_vars(ReceiverAccept(s))
        /\ WF_vars(ReceiverHandleBadMac(s))
        /\ WF_vars(ReceiverLockExhausted(s))

\* ============================================================================
\* Classified Properties (SPECIFICATION.md v0.3-draft, Section 9)
\* ============================================================================

\* --- History Properties (invariants over unrewound ghost histories) ---

\* S1 (history): <= 1 construction per slot; <= 1 seal matching constructed bytes
Inv_S1 ==
    /\ \A s \in SlotId : histConstructions[s] <= 1
    /\ \A s \in SlotId : histSeals[s] <= 1
    /\ histSealMatches

\* H1 (history): at most one lifetime committed acceptance per packet
Inv_H1 == \A s \in SlotId : histAccepts[s] <= 1

\* H2 (history): at most R lifetime MAC checks per receive slot
Inv_H2 == \A s \in SlotId : histMacChecks[s] <= R

\* H3 (history): no MAC check on a slot after it became terminal
Inv_H3 == ~histPostTerminalCheck

\* --- State Invariants (over current durable state) ---

\* S4 (state): inbox implies verified authenticity under ideal-MAC; no duplicate packet_id
Inv_S4 ==
    \A s \in SlotId :
        /\ inboxCount[s] <= 1
        /\ (inboxCount[s] >= 1 =>
                /\ outbox[s] # NoPkt
                /\ inboxPayload[s] = outbox[s].payload)

\* S5a (state): attempt counters bounded in 0..R
Inv_S5a == \A s \in SlotId : rxAttempts[s] \in 0..R

\* S6 (state): epoch/direction isolation & bounded valid indices
Inv_S6 ==
    /\ \A s \in SlotId :
        /\ (epochStatus[<<SenderOf(s[2]), s[1]>>] \in {"ABSENT", "STAGED"}
            => txState[s] = "FREE" /\ outbox[s] = NoPkt /\ liveTx[s].phase = "NONE")
        /\ (epochStatus[<<ReceiverOf(s[2]), s[1]>>] \in {"ABSENT", "STAGED"}
            => rxState[s] = "OPEN" /\ rxAttempts[s] = 0 /\ inboxCount[s] = 0 /\ liveRx[s].phase = "NONE")
        /\ (epochStatus[<<SenderOf(s[2]), s[1]>>] = "RETIRED"
            => liveTx[s].phase = "NONE")
        /\ (epochStatus[<<ReceiverOf(s[2]), s[1]>>] = "RETIRED"
            => liveRx[s].phase = "NONE")

\* Direct check from IMPLEMENTATION_PLAN Phase 1 item 2:
\* Legitimate sender emits at most one distinct wire value per slot
Inv_UniqueLegitEmit ==
    \A p1, p2 \in histEmittedLegit : p1.slot = p2.slot => p1 = p2

\* --- Step Properties (temporal action properties [][Action]_vars) ---

\* S2 (step): every legitimate Transmit step emits exact current outbox value for ACTIVE epoch
Prop_S2 ==
    [][lastStep'.kind = "SENDER_TRANSMIT" =>
        /\ lastStep'.slot \in SlotId
        /\ epochStatus[<<SenderOf(lastStep'.slot[2]), lastStep'.slot[1]>>] = "ACTIVE"
        /\ outbox[lastStep'.slot] # NoPkt
        /\ lastStep'.pkt = outbox[lastStep'.slot]]_vars

\* S3 (step): no BURNED/SEALED -> FREE; terminal rxState and RETIRED epoch monotonic
Prop_S3 ==
    [][\A s \in SlotId :
        /\ (txState[s] = "BURNED" => txState'[s] \in {"BURNED", "SEALED"})
        /\ (txState[s] = "SEALED" => txState'[s] = "SEALED")
        /\ (rxState[s] \in {"ACCEPTED", "REJECTED_AUTHENTICATED_FORMAT", "LOCKED"}
            => rxState'[s] = rxState[s])
      /\ \A ep_e \in Endpoints \X EPOCHS :
        (epochStatus[ep_e] = "RETIRED" => epochStatus'[ep_e] = "RETIRED")]_vars

\* S5b (step): rxAttempts never decreases under endpoint actions
Prop_S5b ==
    [][\A s \in SlotId : rxAttempts'[s] >= rxAttempts[s]]_vars

\* S5c (step): every MAC check consumes a live one-shot receive-check authority from a prior reservation
Prop_S5c ==
    [][\A s \in SlotId :
        (histMacChecks'[s] > histMacChecks[s]) =>
            /\ liveRx[s].phase = "AUTH"
            /\ liveRx'[s].phase \in {"PASS", "FAIL"}]_vars

\* S7 (step): retirement prevents sender/receiver transitions; crash grants no new authority
Prop_S7 ==
    [][/\ \A s \in SlotId :
            /\ (epochStatus[<<SenderOf(s[2]), s[1]>>] = "RETIRED" =>
                /\ txState'[s] = txState[s]
                /\ outbox'[s] = outbox[s]
                /\ histConstructions'[s] = histConstructions[s])
            /\ (epochStatus[<<ReceiverOf(s[2]), s[1]>>] = "RETIRED" =>
                /\ rxState'[s] = rxState[s]
                /\ rxAttempts'[s] = rxAttempts[s]
                /\ histMacChecks'[s] = histMacChecks[s])
       /\ (lastStep'.kind = "CRASH" =>
            \A s \in SlotId :
                /\ (liveTx[s].phase = "NONE" => liveTx'[s].phase = "NONE")
                /\ (liveRx[s].phase = "NONE" => liveRx'[s].phase = "NONE"))]_vars

\* S8 (step): no network/adversary event alters sender allocation state
Prop_S8 ==
    [][lastStep'.kind = "ADV_INJECT" =>
        txState' = txState /\ txOwner' = txOwner /\ outbox' = outbox]_vars

\* S9 (step): no external delivery before durable inbox commit
Prop_S9 ==
    [][\A s \in SlotId :
        (~histDelivered[s] /\ histDelivered'[s]) => inboxCount[s] >= 1]_vars

\* Uninterrupted-processing safety (Section 9):
\* If receiver reserved for genuine packet on ACTIVE OPEN slot, and reaches outcome
\* without crash/retirement, it never ends in FAIL/LOCKED.
Inv_UninterruptedSafety ==
    \A s \in SlotId :
        (liveRx[s].phase = "FAIL" => ~IsGenuine(liveRx[s].pkt))

\* Conditional Liveness (Section 9):
\* For a sealed slot transmitted to the network in an always-ACTIVE epoch with no
\* adversary injections and rxCrashCount < R, the packet eventually reaches inbox.
Prop_ConditionalLiveness ==
    \A s \in SlotId :
        (outbox[s] # NoPkt /\ outbox[s] \in network /\ epochStatus[<<ReceiverOf(s[2]), s[1]>>] = "ACTIVE")
        ~> (inboxCount[s] = 1 \/ rxState[s] = "LOCKED" \/ epochStatus[<<ReceiverOf(s[2]), s[1]>>] = "RETIRED")

\* Stronger liveness for the clean crash-bounded config (ENABLE_ADV_INJECT = FALSE,
\* ENABLE_IMPORT_RETIRE = FALSE, MAX_RX_CRASHES = R - 1):
\* Every sealed slot transmitted MUST eventually reach inboxCount[s] = 1 (never LOCKED!).
Prop_LivenessNoLock ==
    \A s \in SlotId :
        (outbox[s] # NoPkt /\ outbox[s] \in network) ~> (inboxCount[s] = 1)

=============================================================================
