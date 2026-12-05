# Entropy Ledger: Phase 5 Physical Entropy Feasibility & Provisioning Procedure

**Date:** 2026-12-05 | **Applies to:** `SPECIFICATION.md` v0.3-draft (Sections 2 and 6) | **Status:** Feasibility study and draft provisioning procedure. **`RESEARCH` profile remains LOCKED and UNENTERED** until an independent human cryptographer reviews both the security argument (`DECISION_LOG.md` D-20, D-21) and a hardware-specific physical-source min-entropy justification (`D-15`).

---

## 1. Why Off-the-Shelf Hardware RNGs Usually Fail the `RESEARCH` Rule

`SPECIFICATION.md` Section 2 forbids justifying uniformity in `RESEARCH` mode by computational indistinguishability, a random-oracle heuristic, or a conditioner's name or certification alone. Many commercial USB TRNGs pass raw physical noise through an internal AES-CBC-MAC, SHA-256, or NIST SP 800-90A DRBG conditioner. Those conditioners are fine for computational cryptography, but they introduce an unproved computational assumption and violate `RESEARCH`.

To enter `RESEARCH`, the provisioner must tap **unconditioned raw physical samples** and apply an **information-theoretic strong extractor** whose output statistical distance $\delta$ follows mathematically from a documented physical min-entropy lower bound.

---

## 2. Candidate Physical Sources & Min-Entropy Model Template

Before any hardware device is approved for `RESEARCH`, a device-specific appendix must justify:

1. **Physical process:** e.g., reverse-biased avalanche breakdown / Johnson-Nyquist thermal noise digitized by an ADC, free-running ring-oscillator phase jitter, or optical quantum shot-noise / photon-arrival-time sampling.
2. **Adversary side information $E$:** electromagnetic emanations, power-rail coupling, ambient temperature/supply-voltage variation, and sampling-clock drift that an adversary outside the provisioning room might model or influence.
3. **Conditional min-entropy lower bound:** for each raw block $X_k \in \{0,1\}^m$, a physically justified lower bound on average conditional min-entropy
   $$\widetilde{H}_\infty(X_k \mid X_1, \dots, X_{k-1}, E) \ge k_{\min}$$
   (a *block source*, ruling out hidden inter-block correlations). NIST SP 800-90B IID / non-IID estimators serve strictly as **rejection filters** to catch gross hardware failure; they do not prove $k_{\min}$ or $\delta$.

---

## 3. Information-Theoretic Strong Extractor & Whole-Vault $\delta$ Composition

### Extractor Choice
Use a **seeded binary Toeplitz matrix strong extractor** $\mathrm{Ext}(X_k, S) = T_S \cdot X_k$ over $\mathrm{GF}(2)$, mapping $m$ raw input bits to $\ell = 256$ output bits using a seed $S \in \{0,1\}^{m+\ell-1}$ (`149` bytes when $m = 936$).

### Theorem & Conditions (`SECURITY_ARGUMENT.md` Claim 7, AM-26, AM-32)
By the Leftover Hash Lemma (Impagliazzo–Levin–Luby 1989; generalized to average conditional min-entropy by Dodis et al. 2008), because binary Toeplitz hashing is universal:
$$\varepsilon_{\text{block}} = \mathrm{SD}\big((\mathrm{Ext}(X_k, S), S, X_{<k}, E),\; (U_\ell, S, X_{<k}, E)\big) \le \frac{1}{2} \cdot 2^{-(k_{\min} - \ell)/2}.$$

To compose $\delta$ across all $M$ output blocks of a vault while **reusing a single seed $S$**, **all three conditions MUST hold**:
1. **Block-source conditional min-entropy:** every block satisfies $\widetilde{H}_\infty(X_k \mid X_1, \dots, X_{k-1}, E) \ge k_{\min}$.
2. **Strong extractor:** Toeplitz extraction is strong (output stays close to uniform even given $S$, so $S$ need not be secret).
3. **Joint seed independence:** the seed $S$ is drawn from a physically independent source (e.g., an independent hardware source or fresh audited dice/radioactive/optical seed) **jointly independent of $(X_1, \dots, X_M, E)$**. If the seed itself has statistical distance $\delta_{\text{seed}}$ from uniform, then by the hybrid argument (replacing block $M$ down to block $1$):
   $$\delta_{\text{vault}} \le \delta_{\text{seed}} + M \cdot \varepsilon_{\text{block}}.$$

### Worked Negative Control (TR-08 / Claim 7)
If condition (1) fails—for example, a faulty hardware source emits the **same raw block twice** ($X_2 = X_1$)—reusing seed $S$ yields $\mathrm{Ext}(X_1, S) = \mathrm{Ext}(X_2, S)$, causing **direct pad reuse** even if each block examined alone appears uniform. `experiments/entropy_feasibility.py` verifies this mechanically (`negative_control_identical_blocks_equal: true`).

---

## 4. Measured Feasibility Budgets (`evidence/phase5_entropy_feasibility.json`)

Parameters: $\ell = 256$ output bits/block, conservative physical raw rate $h = 0.5$ bits of conditional min-entropy per raw bit, target whole-vault $\delta_{\text{vault}} \le 2^{-80}$ (excluding $\delta_{\text{seed}}$):
- Required surplus: $k_{\min} - \ell \ge 212$ bits $\implies k_{\min} = 468$ bits $\implies m = 936$ raw bits (`117` bytes) per `32`-byte output block (**raw-to-output ratio `3.6562×`**, single seed size **`149` bytes**).
- Per-block error: $\varepsilon_{\text{block}} \le \frac{1}{2} \cdot 2^{-106} = 2^{-107}$.
- Measured pure-Python Toeplitz extraction throughput (`experiments/entropy_feasibility.py`, Python 3.12.9, single core): **`4.105` Mbps** (multi-Gbps achievable in C/SIMD if needed).

| Slots / Dir ($N$) | Vault Size (Both Dirs) | Raw Physical Input Needed | Extraction Blocks ($M$) | Vault $\delta$ Upper Bound | Time @ 1 Mbps Raw | Time @ 10 Mbps Raw | Time @ 100 Mbps Raw |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 0.0422 GB | 0.1544 GB | 1,320,000 | $\le 2^{-86.67}$ | 0.34 hr | 0.03 hr (2 min) | 0.21 min |
| 100,000 | 0.4224 GB | 1.5444 GB | 13,200,000 | $\le 2^{-83.35}$ | 3.43 hr | 0.34 hr (20 min) | 2.06 min |
| 1,000,000 | 4.2240 GB | 15.4440 GB | 132,000,000 | $\le 2^{-80.02}$ | 34.32 hr | 3.43 hr | 20.59 min |

**Feasibility conclusion:** Provisioning `100,000`–`1,000,000` slots is physically practical (20 minutes to 3.5 hours at 10–100 Mbps raw physical sampling, fitting on an ordinary USB flash drive or SD card), **provided** the physical source's conditional min-entropy bound is independently reviewed and validated.

---

## 5. Written Offline Provisioning Runbook (Precondition for `RESEARCH`)

1. **Provisioning machine:** dedicated, air-gapped machine booted from a verified read-only live image with networking disabled and swap disabled; working buffers mounted strictly on volatile RAM (`tmpfs`).
2. **Epoch ID & seed generation:** draw `epoch_id` (16 bytes) from OS CSPRNG (never from vault entropy, D-17); draw the `149`-byte extractor seed from a physically independent source jointly independent of the raw block stream.
3. **Health rejection filters:** run continuous startup and online health checks (repetition count & adaptive proportion filters per NIST SP 800-90B) on raw physical samples; abort and discard the entire epoch on any health alarm.
4. **Discard on interruption:** if provisioning is interrupted for any reason, **discard the entire epoch**; never resume a partial provisioning run (`SPECIFICATION.md` Section 6).
5. **Dual-package emission & private cross-check:** write `alice_<epoch>.vault` (`role=A`) and `bob_<epoch>.vault` (`role=B`) onto two dedicated transport media using atomic temp-file + `fsync(file)` + `rename` + `fsync(dir)`. Re-read both written media and verify that both pass their private whole-package integrity checks AND carry identical shared secret-core digests, identical `(epoch_id, N, profile)`, and complementary roles (`A` vs `B`). Never export, print, or log the private digests.
6. **Physical custody & residue handling:** physically deliver each medium to its endpoint via a trusted process; initialize each endpoint with explicit immutable local role (`el init --role alice|bob --package ...`, D-26); power down the provisioning machine to clear volatile RAM; document physical erasure limits of transport media (SSD/flash wear-leveling prevents software-only certified erasure; destroy or lock away spent provisioning media as secret material).

---

## 6. Gate Status

- **Phase 5 TEST demo (`el demo` / `src/entropy_ledger/web_demo.py`):** implemented, tested, and clearly locked to `TEST` profile (synthetic keys only; `RESEARCH` requests fail closed with HTTP 400).
- **`RESEARCH` profile:** **NOT ENTERED.** Entering `RESEARCH` or adopting active-secrecy Claim 8 requires (a) independent human cryptographic review of `SPECIFICATION.md` v0.3-draft and `SECURITY_ARGUMENT.md` Claims 5, 6, and 8, and (b) independent review of the hardware-specific physical-source min-entropy model.
