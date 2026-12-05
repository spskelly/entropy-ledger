# Entropy Ledger: Future Implementation Roadmap

**Date:** 2026-12-05 | **Status:** Non-normative planning and learning roadmap. `SPECIFICATION.md` at its current version remains the sole normative document (`DECISION_LOG.md` D-25).

This document maps how the project builds from the frozen Phase 0 specification (`SPECIFICATION.md` v0.3-draft) through a working, formally verified protocol core, a clean demo UI, and an optional follow-on exploration into a practical "meet-up" messenger.

---

## Track A: Entropy Ledger (Information-Theoretic Protocol & Verification)

Goal: build a clean, reproducible, zero-hardness-assumption messaging core—proving what crash-safe local state, bounded authentication, and adversarial transport actually cost when you refuse to rely on computational assumptions.

### Phase 1: Formal Model and Negative Controls (`formal/Protocol.tla`)
- Model the `SPECIFICATION.md` v0.3-draft state machine in TLA+ (`txState`, `outbox`, `network`, `rxAttempts`, `rxState`, bag/sequence `inbox`, `liveOperations`, `epochStatus`, and unrewound ghost histories).
- Exhaustively verify all state invariants (`S4`, `S5a`, `S6`), step properties (`S2`, `S3`, `S5b`, `S5c`, `S7`, `S8`, `S9`), history properties (`S1`, `H1`–`H3`), uninterrupted-processing safety, and crash-bounded conditional liveness with TLC.
- Run and archive every predeclared negative control (sender/receiver rollback, terminal discard removed, emit before commit, construct before burn, verification before reservation, reclaimed interrupted reservation, unconsumed construction authority, lost burn, lost reservation, unbounded crashes).

### Phase 2: Information-Theoretic Primitives & Staging (`framing.py`, `otp.py`, `authentication.py`, `provisioning.py`, `vault.py`)
- Strict 1,072-byte wire framing and shared RFC 3629 UTF-8 plaintext validator/parser.
- Exact-length OTP XOR and binary Toeplitz MAC: direct nested-loop reference oracle + bit-identical pure-Python `int.bit_count()` implementation, verified with hand vectors, independent vectors, and exhaustive tiny-family enumeration (`C01`, `C02`).
- TEST-profile provisioning with immutable local role binding (`D-26`), `1 <= N <= 2^63 - 1`, private whole-package integrity checks, non-secret `package_binding_id`, and atomic `fsync(file)` + `rename` + `fsync(dir)` staging.

### Phase 3: Durable State Machine, Endpoint Facade & Relay (`ledger.py`, `protocol.py`, `relay.py`, `cli.py`)
- Single write-capable SQLite connection via validating factory enforcing `journal_mode`, `synchronous`, and `PRAGMA foreign_keys = ON` (`D-23`), OS-level exclusive process lock independent of SQLite connections (`R14`), startup `PRAGMA integrity_check` + cross-table invariant checks (`R10`), and zero durable `audit` writes on pre-check discards (`R23`).
- **UI-agnostic `Endpoint` facade (`protocol.py`):** all commands return typed, JSON-serializable result DTOs; dedicated read-only query methods (`get_status`, `list_epochs`, `get_inbox`, `get_outbox`, `get_alerts`); structured public event hook (doubling as the Phase 3 TLA+ trace-checking stream); network I/O kept strictly outside DB transactions and retirement serialization gates.
- Opaque relay with unconditional dequeue/ack (`N05`) and minimal CLI (`cli.py`).
- Full Tier-1 subprocess-kill recovery tests and Hypothesis stateful property tests.

### Phase 4: Hostile-Network Simulator, Tier-2 Durability & Benchmarks
- Deterministic storage fault-injection layer testing all five Tier-2 boundaries (sender burn, receiver reservation, inbox+terminal, retirement/tombstone, and package `fsync`/dir-`fsync`) with failing negative controls.
- Predeclared hostile-network sweeps (drop, burst, reorder, duplicate, partition, slot-lockout attacks) measuring entropy wasted per delivered payload byte and comparing `R = 8` vs `R = 256` (`D-05`).

### Phase 5: Honest Demo UI & Physical Entropy Feasibility
- **Pluggable Demo UI (built cleanly on top of the Phase 3 `Endpoint` facade with zero core changes):**
  - Either an in-process terminal UI (e.g., Textual) or a thin `127.0.0.1` HTTP/WebSocket bridge + lightweight browser UI inside the single owning process.
  - Honest UX reflecting the protocol's real physics: "entropy fuel gauge" (remaining send/receive slots per epoch), explicit `queued` / `submitted` / `received` states (no fake delivery checkmarks), visual out-of-order slot gaps, clear `LOCKED` vs critical `REJECTED_AUTHENTICATED_FORMAT` alarms, and an unmistakable `TEST` vs `RESEARCH` profile banner.
- **Physical entropy feasibility (`RESEARCH` gate):** written provisioning procedure specifying physical source, min-entropy model, strong extractor + jointly independent seed, and joint domain `delta`, gated on independent human cryptographic review (`D-20`, `D-21`).

### Phase 6 (Optional): Hardware Custody Research
- Separate threat model for dedicated hardware monotonic counters (anti-rollback) and physical erasure of used slots (forward secrecy).

---

## Track B: Future Follow-On Exploration — "Meet-Up Messenger" Prototype

*Separate design (sibling repository or future v2 track); not part of `SPECIFICATION.md` v0.3-draft.*

Motivation: take the hardest lessons learned from Track A (fixed-size opaque packets, untrusted dead-drop relays, crash-safe state machines, TLA+ formal modeling) and apply them to a **practical, user-friendly, surveillance-resistant messenger** built around an in-person pairing mechanic ("meet up once to unlock DMs").

### Core Architectural Layers
1. **In-Person Pairing Ceremony (Zero PKI, Zero Phone Numbers, Camera-Safe):**
   - **NFC tap** (1–2 cm range, invisible to overhead cameras) or **USB-C tap**, or **mutual QR + whispered 4-word PAKE (SPAKE2)** so even a security camera filming both screens cannot recover the shared secret.
   - Exchanges: a fresh **256-bit random symmetric Pre-Shared Key (PSK)** + **hybrid post-quantum public keys (`X25519 + ML-KEM`)** + **anonymous one-way relay mailbox addresses**.
   - Security payoff: even if future AI/quantum advances break both classical ECC and structured lattices, an attacker who wasn't physically present at the tap still faces a 256-bit symmetric key (128-bit post-quantum security under Grover).
2. **Forward-Secrecy Ratchet + Optional "Zero-Math Mode":**
   - Normal messages use a symmetric hash/AEAD ratchet (e.g., `BLAKE3`/`SHA-3` + `AES-256-GCM` or `ChaCha20-Poly1305`) deleting old message keys immediately—solving Track A's lack of forward secrecy and multi-gigabyte storage cost.
   - Optional hybrid mode: a fast 10-second USB-C tap can also load a finite Entropy Ledger OTP reserve for an explicit "Zero-Math / Information-Theoretic" toggle on individual ultra-sensitive messages.
3. **Metadata-Resistant Transport:**
   - Reuses Track A's fixed-size padded packets and unconditional-dequeue opaque dead-drop queues, routed over **Tor v3 onion services** (or mixnets) with optional cover traffic to hide message size, social graph, and timing from relays.
4. **Honest Physical-World Threat Boundary:**
   - Explicitly documents what cryptography and Tor **cannot** hide: physical-world co-location metadata (e.g., license-plate readers like Flock, cellular tower records, or Bluetooth/Wi-Fi probing during physical meet-ups).

### Shared Reusable Artifacts Between Track A and Track B
- `framing.py` (fixed-length padded canonical framing)
- `relay.py` (untrusted opaque dead-drop transport with unconditional dequeue)
- TLA+ modeling & negative-control verification workflow
- UI-agnostic `Endpoint` facade + honest-status UI components
