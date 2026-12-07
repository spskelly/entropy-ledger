# Entropy Ledger

**Research proof-of-concept for pairwise asynchronous messaging whose content confidentiality and bounded authentication do not rely on computational hardness assumptions, and whose key-use safety requires no distributed agreement.**

> **Status (`v0.3-draft`, Phases 1–5 complete in `TEST` profile):** Formulated, formally modeled in TLA+/TLC, implemented in zero-dependency Python 3.12+ / SQLite, verified under Tier-1 subprocess kills, Tier-2 storage fault injection, and hostile-network sweeps. **For research and `TEST`-profile use only.** Not audited by a human cryptographer; `RESEARCH` profile and active-secrecy Claim 8 remain locked/unadopted (`D-20`, `D-21`).

---

## Architecture & Key Properties

- **Zero-hardness-assumption core:** Fixed 1,072-byte wire packets (`32B` header + `1,024B` OTP ciphertext + `16B` masked binary Toeplitz MAC over $\mathrm{GF}(2)$, `2,112` secret bytes per directional slot).
- **No distributed agreement needed for safety:** Each direction (`A→B`, `B→A`) has one sending authority; burn-before-read local SQLite transactions (`WAL + synchronous=FULL` or `DELETE + synchronous=EXTRA`, `PRAGMA foreign_keys = ON`), one-shot in-memory construction & receive-check authorities (`D-22`, `S5c`), and OS-level exclusive process locks prevent slot reuse across crashes and concurrent callers.
- **Bounded adversarial verification:** Durable per-slot attempt cap (`R = 8` provisional baseline, benchmarked against `R = 256`), zero durable writes on pre-check discards (`R23`), unconditional relay dequeue/ack (`N05`), and immediate critical surfacing for `REJECTED_AUTHENTICATED_FORMAT` (`D-28`).
- **UI-agnostic `Endpoint` facade:** All state transitions live in [protocol.py](src/entropy_ledger/protocol.py); the CLI ([cli.py](src/entropy_ledger/cli.py)) and localhost interactive web demo ([web_demo.py](src/entropy_ledger/web_demo.py)) wrap it with zero protocol changes.

## Project Artifacts

| Area | Primary Documents / Code |
|---|---|
| **Normative Spec (sole authority, D-25)** | [docs/SPECIFICATION.md](docs/SPECIFICATION.md) (`v0.3-draft`, tag `v0.3-draft-freeze`) |
| **Security Argument, Threat Model, Decisions** | [docs/SECURITY_ARGUMENT.md](docs/SECURITY_ARGUMENT.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/DECISION_LOG.md](docs/DECISION_LOG.md) |
| **Roadmap & Future Meet-Up Messenger** | [docs/ROADMAP.md](docs/ROADMAP.md), [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) |
| **Phase 1: TLA+ Formal Model (40/40 TLC checks)** | [formal/Protocol.tla](formal/Protocol.tla), [formal/PHASE1_REPORT.md](formal/PHASE1_REPORT.md) |
| **Phase 2–3: Core Python Implementation** | `src/entropy_ledger/` (`framing.py`, `otp.py`, `authentication.py`, `provisioning.py`, `vault.py`, `ledger.py`, `protocol.py`, `relay.py`, `cli.py`) |
| **Phase 4: Fault Harness & Sweeps (180 runs, 0 violations)** | `simulator/`, `experiments/`, [evidence/PHASE4_REPORT.md](evidence/PHASE4_REPORT.md) |
| **Phase 5: Honest Demo UI & Physical Entropy Study** | [docs/index.html](docs/index.html) (GitHub Pages landing page), [docs/demo.html](docs/demo.html) (static browser sandbox), [src/entropy_ledger/web_demo.py](src/entropy_ledger/web_demo.py) (local SQLite demo), [docs/PHASE5_PROVISIONING_AND_FEASIBILITY.md](docs/PHASE5_PROVISIONING_AND_FEASIBILITY.md) |

## Quick Start

```powershell
# 1. Create virtual environment & install editable package with dev tools
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"

# 2. Run the complete automated test suite (unit, property, Tier-1 subprocess kills, Tier-2 storage faults, web demo)
.venv\Scripts\pytest.exe

# 3. Run the Phase 1 TLA+/TLC formal verification suite (requires Java + .tools/tla2tools.jar)
powershell -NoProfile -NonInteractive -File formal\run_all_checks.ps1

# 4. Run the cryptographic sanity check script
powershell -NoProfile -NonInteractive -File docs\review_checks.ps1

# 5. Launch the interactive localhost TEST-profile demo UI (http://127.0.0.1:8765)
.venv\Scripts\el.exe demo
```

## Explicit Limitations & Non-Goals

- **No human cryptographic review yet** (`D-20`): four AI adversarial reviews are recorded in `docs/REVIEW_FINDINGS.md`, `SECOND_REVIEW.md`, `SECOND_REVIEW_FOLLOWUP.md`, `THIRD_REVIEW.md`, and `FOURTH_REVIEW.md`, but human review is required before promoting any `RESEARCH` security claim.
- **No rollback protection in software:** restoring a backup, VM snapshot, or synced directory causes pad reuse (`R08`) and voids receiver attempt caps (`R13`).
- **No forward secrecy in baseline:** used pads remain on disk (`D-19`); hardware monotonic counters and physical erasure are deferred to optional Phase 6.
- **No constant-time Python execution or metadata hiding:** traffic timing, counts, and public headers are not hidden.
