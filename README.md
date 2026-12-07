# Entropy Ledger

**Research proof-of-concept for pairwise asynchronous messaging whose content confidentiality and bounded authentication rely on zero computational hardness assumptions, and whose key-use safety requires no distributed agreement.**

**[Live Project Overview](https://spskelly.github.io/entropy-ledger/)** · **[Interactive Browser Sandbox & 7-Step Tour](https://spskelly.github.io/entropy-ledger/demo.html)** · **[Normative Specification (`v0.3-draft`)](docs/SPECIFICATION.md)**

> **Research POC — `TEST` Profile Only:** Formulated, formally modeled in TLA+/TLC, implemented in zero-dependency Python 3.12+ / SQLite, and verified under Tier-1 subprocess kills, Tier-2 storage fault injection, and hostile-network sweeps. **Not audited by a human cryptographer and not for real secrets.** The `RESEARCH` profile and active-secrecy Claim 8 remain locked/unadopted (`D-20`, `D-21`).

---

## Why This Exists

Most modern encryption bets on structured mathematical puzzles (factoring, elliptic curves, or structured lattices). **Entropy Ledger** is a curiosity-driven thought experiment asking what asynchronous messaging looks like if you drop *every* computational hardness assumption—falling all the way back to **Shannon's one-time pad (1949)** and **Wegman–Carter universal-hash authentication (1981)**—and engineer the real systems trade-offs honestly: crashes, untrusted relays, out-of-order delivery, and brute-force injection, without hand-waving the physical and operational costs.

It is **not** a replacement for Signal; it is a transparent, formally modeled study of the mathematical floor of private communication.

---

## Architecture & Key Properties

- **Zero-hardness-assumption cryptographic core:** Fixed **1,072-byte** wire packets (`32B` public header + `1,024B` OTP ciphertext + `16B` masked binary Toeplitz MAC over $\mathrm{GF}(2)$, consuming `2,112` secret bytes per directional slot).
- **No distributed agreement needed for key safety:** Each direction (`A→B`, `B→A`) has one sending authority and disjoint pre-shared reserves. Two-transaction burn-before-read local SQLite ledgers (`WAL + synchronous=FULL` or `DELETE + synchronous=EXTRA`, `PRAGMA foreign_keys = ON`), one-shot in-memory construction & receive-check authorities (`D-22`, `S5c`), and OS-level exclusive process locks prevent pad reuse across crashes and concurrent callers.
- **Bounded adversarial verification:** Durable per-slot attempt reservation *before* MAC checking (`R = 8` provisional baseline, benchmarked against `R = 256`), zero durable writes on pre-check discards (`R23`), unconditional relay dequeue/ack (`N05`), and immediate critical anomaly surfacing for `REJECTED_AUTHENTICATED_FORMAT` (`D-28`).
- **UI-agnostic `Endpoint` facade:** All state transitions live in [src/entropy_ledger/protocol.py](src/entropy_ledger/protocol.py); the CLI ([cli.py](src/entropy_ledger/cli.py)) and localhost interactive web demo ([web_demo.py](src/entropy_ledger/web_demo.py)) wrap it with zero protocol changes. A standalone, bit-exact JavaScript engine powers the [static browser sandbox](https://spskelly.github.io/entropy-ledger/demo.html).

---

## Project Artifacts & Verification

| Area | Summary | Primary Documents / Code |
|---|---|---|
| **Normative Spec (`D-25`)** | Sole normative authority (`v0.3-draft`, tag `v0.3-draft-freeze`) | [docs/SPECIFICATION.md](docs/SPECIFICATION.md) |
| **Security & Governance** | Threat model, security argument, decision log, 4 adversarial reviews | [docs/SECURITY_ARGUMENT.md](docs/SECURITY_ARGUMENT.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/DECISION_LOG.md](docs/DECISION_LOG.md) |
| **Roadmap & Future Work** | Phased build record and optional hardware-backed Phase 6 concepts | [docs/ROADMAP.md](docs/ROADMAP.md), [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) |
| **Phase 1: Formal Model** | **40 / 40** TLA+/TLC checks (up to 381k states + 16 failing negative controls) | [formal/Protocol.tla](formal/Protocol.tla), [formal/PHASE1_REPORT.md](formal/PHASE1_REPORT.md) |
| **Phases 2–3: Core Engine** | Zero-dependency Python 3.12+ core + Java 21 / Python / JS bit-exact vectors + Tier-1 subprocess kill tests | `src/entropy_ledger/` (`framing.py`, `otp.py`, `authentication.py`, `provisioning.py`, `vault.py`, `ledger.py`, `protocol.py`, `relay.py`, `cli.py`) |
| **Phase 4: Faults & Sweeps** | Tier-2 storage fault harness; **180** hostile-network sweeps, **0** invariant violations; `R=8` vs `R=256` | `simulator/`, `experiments/`, [evidence/PHASE4_REPORT.md](evidence/PHASE4_REPORT.md) |
| **Phase 5: Demo & Entropy Study** | Static GitHub Pages site + localhost SQLite demo + Leftover Hash Lemma Toeplitz extractor (`3.66×` ratio at `h=0.5`) | [docs/index.html](docs/index.html), [docs/demo.html](docs/demo.html), [src/entropy_ledger/web_demo.py](src/entropy_ledger/web_demo.py), [docs/PHASE5_PROVISIONING_AND_FEASIBILITY.md](docs/PHASE5_PROVISIONING_AND_FEASIBILITY.md) |

---

## Quick Start

Try it immediately in your browser with zero setup: **[spskelly.github.io/entropy-ledger/demo.html](https://spskelly.github.io/entropy-ledger/demo.html)**

Or run the Python reference implementation, full test suite (`41` tests), and localhost SQLite demo locally (requires Python 3.12+):

```bash
# 1. Create a virtual environment and install with dev dependencies
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -e ".[dev]"

# 2. Run the full automated test suite (unit, property, Tier-1 kills, Tier-2 faults, demos)
pytest

# 3. Launch the interactive localhost TEST-profile SQLite demo (http://127.0.0.1:8765)
el demo
```

Optional verification scripts (Windows PowerShell):

```powershell
# Phase 1 TLA+/TLC formal verification suite (requires OpenJDK 21 + tla2tools.jar in .tools/)
powershell -NoProfile -NonInteractive -File formal\run_all_checks.ps1

# Cryptographic sanity checks (tiny Toeplitz uniformity + pad-only corruption demonstration)
powershell -NoProfile -NonInteractive -File docs\review_checks.ps1
```

---

## Explicit Limitations & Non-Goals

Information-theoretic security doesn't eliminate hard problems—it moves them out of mathematics and into physics, storage, and operations:

- **No human cryptographic audit yet (`D-20`):** Four AI adversarial reviews are recorded in `docs/` (`REVIEW_FINDINGS.md`, `SECOND_REVIEW.md`, `SECOND_REVIEW_FOLLOWUP.md`, `THIRD_REVIEW.md`, `FOURTH_REVIEW.md`), but independent human cryptographic review is required before promoting any `RESEARCH` security claim.
- **Physical custody & multi-GB "fuel":** `1,000,000` slots/direction requires `4.22 GB` of pre-shared key material per endpoint (`~2.07` secret bytes per max payload byte; `21.1` bytes/byte for 100-byte texts), provisioned offline without leaving digital residue.
- **No software rollback protection:** Restoring a backup, reverting a VM snapshot, or syncing a directory silently rewinds local state—causing immediate sender pad reuse (`R08`) and voiding receiver attempt caps (`R13`).
- **No forward secrecy in baseline (`D-19`):** Used pads remain on disk (SSD wear-leveling and SQLite retain remnants); hardware monotonic counters and physical erasure are deferred to optional Phase 6.
- **Silent slot-lockout DoS & visible metadata:** At `R = 8`, `8.6 KB` of forged traffic permanently locks a slot with no ACK to inform the sender. Timing, volume, and public headers are not hidden, and Python execution is not constant-time.

---

## License

Released under the [MIT License](LICENSE).
