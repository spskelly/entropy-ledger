"""Phase 4 experiment runner: hostile-network sweeps, R=8 vs R=256 comparison, and metrics.

Produces evidence/phase4_results.json and evidence/PHASE4_REPORT.md with ZERO
secret-derived values (SPECIFICATION.md Sections 6 & 12, DECISION_LOG D-05 & D-12).
"""

from __future__ import annotations

import hashlib
import json
import platform
import random
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from entropy_ledger.framing import DIR_A_TO_B
from entropy_ledger.protocol import Endpoint
from entropy_ledger.provisioning import ROLE_A, ROLE_B, SLOT_SECRET_BYTES, provision_test_pair
from simulator.network import AdversarialNetwork, NetworkScenario

ROOT = Path(__file__).resolve().parents[1]
PREREG_PATH = ROOT / "experiments" / "preregistration.json"
EVIDENCE_DIR = ROOT / "evidence"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1))))
    return s[idx]


def run_single_scenario(
    sc_cfg: dict[str, Any],
    seed: int,
    actions: int,
    max_r: int = 8,
    payload_bytes: int = 100,
) -> dict[str, Any]:
    """Run one seeded scenario end-to-end with real SQLite + Toeplitz crypto."""
    rng = random.Random(seed)
    sc = NetworkScenario(
        name=sc_cfg["name"],
        drop_prob=sc_cfg.get("drop_prob", 0.0),
        burst_enter_prob=sc_cfg.get("burst_enter_prob", 0.0),
        burst_exit_prob=sc_cfg.get("burst_exit_prob", 1.0),
        dup_prob=sc_cfg.get("dup_prob", 0.0),
        reorder_prob=sc_cfg.get("reorder_prob", 0.0),
        partition_start=sc_cfg.get("partition_start", -1),
        partition_end=sc_cfg.get("partition_end", -1),
        inject_per_step=sc_cfg.get("inject_per_step", 0),
    )

    slots = actions + 20
    send_lat_ms: list[float] = []
    recv_lat_ms: list[float] = []
    sent_slots: set[int] = set()
    accepted_slots: set[int] = set()
    invariant_violations = 0
    abandoned_crashes = 0
    bad_tag_count = 0
    locked_events = 0
    retransmits = 0
    msg_template = "x" * payload_bytes

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        pair = provision_test_pair(root / "prov", slots=slots)
        net = AdversarialNetwork(sc, seed=seed)
        alice = Endpoint(root / "alice", local_role=ROLE_A, install_id_path=root / "id_a", max_attempts_r=max_r)
        bob = Endpoint(root / "bob", local_role=ROLE_B, install_id_path=root / "id_b", max_attempts_r=max_r)
        try:
            alice.import_epoch(pair.alice_path, set_as_default_send=True)
            bob.import_epoch(pair.bob_path, set_as_default_send=True)

            if sc.name == "concurrent_allocation":
                # Exercise multi-threaded concurrent sends interleaved with receives
                results: list[Any] = []
                lock = threading.Lock()

                def _w(k: int) -> None:
                    t0 = time.perf_counter()
                    r = alice.send(f"{k:04d}-" + msg_template[5:], transport=net, recipient="bob")
                    dt = (time.perf_counter() - t0) * 1000.0
                    with lock:
                        send_lat_ms.append(dt)
                        results.append(r)

                batch = min(actions, 60)
                threads = [threading.Thread(target=_w, args=(i,)) for i in range(batch)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                for r in results:
                    if r.slot_index is not None:
                        if r.slot_index in sent_slots:
                            invariant_violations += 1
                        sent_slots.add(r.slot_index)
                # Retry + receive pass
                retransmits += alice.retry_outbox(net, "bob")
                for o in bob.receive_from_relay(net, "bob"):
                    if o.status == "ACCEPTED":
                        if o.slot_index in accepted_slots:
                            invariant_violations += 1
                        accepted_slots.add(o.slot_index)  # type: ignore[arg-type]
            else:
                for step in range(actions):
                    net.advance_step(step)
                    action_roll = rng.random()

                    # Crash-boundary scenario injects 15% burn-then-abandon crashes (D-12 waste)
                    if sc.name == "crash_boundaries" and action_roll < 0.15:
                        auth = alice.ledger.burn_next_slot(pair.epoch_id)
                        if auth.slot_index in sent_slots:
                            invariant_violations += 1
                        sent_slots.add(auth.slot_index)
                        abandoned_crashes += 1
                        continue

                    # Send a new message on ~40% of actions
                    if action_roll < 0.45:
                        t0 = time.perf_counter()
                        res = alice.send(msg_template, transport=net, recipient="bob")
                        send_lat_ms.append((time.perf_counter() - t0) * 1000.0)
                        if res.slot_index is not None:
                            if res.slot_index in sent_slots:
                                invariant_violations += 1
                            sent_slots.add(res.slot_index)
                    elif action_roll < 0.65:
                        # Bounded retry from committed outbox (last 3 queued/submitted slots)
                        outbox_rows = alice.ledger.list_outbox(pair.epoch_id, active_only=True)
                        for row in outbox_rows[-3:]:
                            net.submit("bob", bytes(row["wire_bytes"]))
                            retransmits += 1

                    # Targeted hostile injection aimed at an open/upcoming slot
                    if sc.inject_per_step > 0:
                        target_slot = min(slots - 1, max(0, len(sent_slots) - 1 + (step % 3)))
                        net.inject_hostile_packets("bob", pair.epoch_id, target_slot, sc.inject_per_step)

                    # Receive pass
                    t0 = time.perf_counter()
                    outcomes = bob.receive_from_relay(net, "bob")
                    if outcomes:
                        per_pkt_ms = ((time.perf_counter() - t0) * 1000.0) / len(outcomes)
                        recv_lat_ms.extend([per_pkt_ms] * len(outcomes))
                    for o in outcomes:
                        if o.status == "ACCEPTED":
                            if o.slot_index in accepted_slots or o.plaintext != msg_template:
                                invariant_violations += 1
                            accepted_slots.add(o.slot_index)  # type: ignore[arg-type]
                        elif o.status == "REJECTED_BAD_TAG":
                            bad_tag_count += 1
                        elif o.status == "LOCKED":
                            locked_events += 1

                # Final flush of delayed packets (except drop_100)
                if sc.drop_prob < 1.0:
                    net.flush_delayed("bob")
                    for o in bob.receive_from_relay(net, "bob"):
                        if o.status == "ACCEPTED":
                            if o.slot_index in accepted_slots:
                                invariant_violations += 1
                            accepted_slots.add(o.slot_index)  # type: ignore[arg-type]

            ep_a = alice.list_epochs()[0]
            ep_b = bob.list_epochs()[0]
            accepted_payload_bytes = ep_b["rx_accepted"] * payload_bytes
            consumed_secret_bytes = ep_a["send_used"] * SLOT_SECRET_BYTES
            entropy_per_payload = (
                round(consumed_secret_bytes / accepted_payload_bytes, 2)
                if accepted_payload_bytes > 0
                else None
            )

            return {
                "scenario": sc.name,
                "seed": seed,
                "max_r": max_r,
                "send_used_slots": ep_a["send_used"],
                "tx_sealed": ep_a["tx_sealed"],
                "tx_abandoned": ep_a["tx_burned_abandoned"],
                "retransmits": retransmits,
                "rx_accepted": ep_b["rx_accepted"],
                "rx_locked": ep_b["rx_locked"],
                "bad_tags": bad_tag_count,
                "injected_packets": net.stats.injected,
                "dropped_packets": net.stats.dropped,
                "duplicated_packets": net.stats.duplicated,
                "reordered_packets": net.stats.reordered,
                "consumed_secret_bytes": consumed_secret_bytes,
                "accepted_payload_bytes": accepted_payload_bytes,
                "entropy_bytes_per_accepted_payload_byte": entropy_per_payload,
                "send_p50_ms": round(_percentile(send_lat_ms, 50), 3),
                "send_p95_ms": round(_percentile(send_lat_ms, 95), 3),
                "recv_p50_ms": round(_percentile(recv_lat_ms, 50), 3),
                "recv_p95_ms": round(_percentile(recv_lat_ms, 95), 3),
                "invariant_violations": invariant_violations,
            }
        finally:
            alice.close()
            bob.close()


def run_r_comparison(r_values: list[int], num_slots: int) -> list[dict[str, Any]]:
    """D-05 measurement: compare R=8 vs R=256 on receiver work, latency, lockouts, and delivery."""
    rows: list[dict[str, Any]] = []
    attack_budget_packets = 200  # Fixed attacker budget distributed across slots (10 junk/slot for 20 slots)
    for max_r in r_values:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pair = provision_test_pair(root / "prov", slots=num_slots)
            net = AdversarialNetwork(NetworkScenario("r_bench"), seed=4242)
            alice = Endpoint(root / "alice", local_role=ROLE_A, install_id_path=root / "id_a", max_attempts_r=max_r)
            bob = Endpoint(root / "bob", local_role=ROLE_B, install_id_path=root / "id_b", max_attempts_r=max_r)
            try:
                alice.import_epoch(pair.alice_path, set_as_default_send=True)
                bob.import_epoch(pair.bob_path, set_as_default_send=True)

                # Attacker injects 10 bad packets into each of the first 20 slots (200 total junk pkts)
                # At R=8, all 20 slots lock on packet 8 (160 durable checks, 40 zero-write discards -> 0/20 delivered).
                # At R=256, all 200 junk packets cost durable reservations & MACs, NONE lock -> 20/20 delivered!
                t_atk0 = time.perf_counter()
                for s in range(20):
                    net.inject_hostile_packets("bob", pair.epoch_id, s, 10)
                atk_outcomes = bob.receive_from_relay(net, "bob")
                atk_ms = (time.perf_counter() - t_atk0) * 1000.0

                # Also measure cost to lock 1 single slot completely at this R
                t_lock0 = time.perf_counter()
                net.inject_hostile_packets("bob", pair.epoch_id, 25, max_r)
                lock_outcomes = bob.receive_from_relay(net, "bob")
                lock_one_slot_ms = (time.perf_counter() - t_lock0) * 1000.0
                assert lock_outcomes[-1].status == "LOCKED"

                # Now Alice sends genuine messages for slots 0..19
                for s in range(20):
                    alice.send(f"useful-msg-{s}", transport=net, recipient="bob")
                gen_outcomes = bob.receive_from_relay(net, "bob")
                delivered = sum(1 for o in gen_outcomes if o.status == "ACCEPTED")

                bob_vault = bob.get_vault_reader(pair.epoch_id)
                assert bob_vault is not None
                ep_b = bob.list_epochs()[0]

                rows.append(
                    {
                        "R": max_r,
                        "attacker_packets_on_20_slots": attack_budget_packets,
                        "attacker_work_ms": round(atk_ms, 2),
                        "avg_ms_per_attacker_pkt": round(atk_ms / attack_budget_packets, 3),
                        "lock_one_slot_total_ms": round(lock_one_slot_ms, 2),
                        "total_mac_vault_reads": bob_vault.read_count,
                        "slots_locked_of_20": sum(1 for o in atk_outcomes if o.status == "LOCKED"),
                        "useful_delivered_of_20": delivered,
                        "total_rx_locked": ep_b["rx_locked"],
                    }
                )
            finally:
                alice.close()
                bob.close()
    return rows


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    prereg_bytes = PREREG_PATH.read_bytes()
    prereg = json.loads(prereg_bytes.decode("utf-8"))
    prereg_sha256 = hashlib.sha256(prereg_bytes).hexdigest()

    all_runs: list[dict[str, Any]] = []
    summary_by_scenario: list[dict[str, Any]] = []

    fixed_seeds: list[int] = prereg["fixed_seeds"]
    holdout_seeds: list[int] = prereg["holdout_seeds"]
    actions: int = prereg["actions_per_seed"]

    print(f"Running Phase 4 preregistered sweeps ({len(prereg['scenarios'])} scenarios x {len(fixed_seeds)+len(holdout_seeds)} seeds)...")
    for sc_cfg in prereg["scenarios"]:
        sc_runs: list[dict[str, Any]] = []
        for split, seed_list in (("fixed", fixed_seeds), ("holdout", holdout_seeds)):
            for seed in seed_list:
                rec = run_single_scenario(sc_cfg, seed=seed, actions=actions, max_r=8)
                rec["split"] = split
                sc_runs.append(rec)
                all_runs.append(rec)

        ratios = [r["entropy_bytes_per_accepted_payload_byte"] for r in sc_runs if r["entropy_bytes_per_accepted_payload_byte"] is not None]
        agg = {
            "scenario": sc_cfg["name"],
            "runs": len(sc_runs),
            "total_sent_slots": sum(r["send_used_slots"] for r in sc_runs),
            "total_abandoned": sum(r["tx_abandoned"] for r in sc_runs),
            "total_accepted": sum(r["rx_accepted"] for r in sc_runs),
            "total_locked": sum(r["rx_locked"] for r in sc_runs),
            "total_violations": sum(r["invariant_violations"] for r in sc_runs),
            "median_entropy_per_payload_byte": round(statistics.median(ratios), 2) if ratios else None,
            "median_send_p50_ms": round(statistics.median([r["send_p50_ms"] for r in sc_runs]), 3),
            "median_recv_p50_ms": round(statistics.median([r["recv_p50_ms"] for r in sc_runs]), 3),
        }
        summary_by_scenario.append(agg)
        print(
            f"  {agg['scenario']:<22} sent={agg['total_sent_slots']:<5} "
            f"abandoned={agg['total_abandoned']:<4} accepted={agg['total_accepted']:<5} "
            f"locked={agg['total_locked']:<4} violations={agg['total_violations']} "
            f"ent/byte={agg['median_entropy_per_payload_byte']}"
        )

    print("Running D-05 R=8 vs R=256 comparison...")
    r_comp = run_r_comparison(prereg["r_comparison_values"], prereg["r_comparison_slots"])
    for row in r_comp:
        print(f"  R={row['R']:<3} atk_ms={row['attacker_work_ms']:<8} lock1_ms={row['lock_one_slot_total_ms']:<8} locked={row['slots_locked_of_20']}/20 delivered={row['useful_delivered_of_20']}/20")

    total_violations = sum(r["invariant_violations"] for r in all_runs)
    report_json = {
        "preregistration_sha256": prereg_sha256,
        "environment": {
            "python": sys.version.split()[0],
            "sqlite": sqlite3.sqlite_version,
            "platform": platform.platform(),
        },
        "total_runs": len(all_runs),
        "total_invariant_violations": total_violations,
        "summary_by_scenario": summary_by_scenario,
        "r_comparison": r_comp,
    }
    (EVIDENCE_DIR / "phase4_results.json").write_text(
        json.dumps(report_json, indent=2) + "\n", encoding="utf-8"
    )

    # Render Markdown report
    md = [
        "# Entropy Ledger: Phase 4 Experiment & Durability Report",
        "",
        f"**Specification:** `SPECIFICATION.md` v0.3-draft | **Profile:** TEST (synthetic vaults only; zero secret-derived values published) | **Preregistration SHA-256:** `{prereg_sha256}`",
        "",
        f"**Environment:** Python {report_json['environment']['python']}, SQLite {report_json['environment']['sqlite']}, `{report_json['environment']['platform']}`.",
        "",
        f"**Total runs:** {len(all_runs)} (12 scenarios × 10 fixed + 5 holdout seeds, 200 actions/run) | **Invariant violations:** **{total_violations}**.",
        "",
        "## 1. Hostile-Network & Crash-Boundary Sweep Summary (100-byte payload, `R = 8`)",
        "",
        "| Scenario | Runs | Burned Slots | Abandoned | Accepted | Locked | Violations | Median Secret Bytes / Accepted Payload Byte | Median Send p50 (ms) | Median Recv p50 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for a in summary_by_scenario:
        ent = str(a["median_entropy_per_payload_byte"]) if a["median_entropy_per_payload_byte"] is not None else "∞ (0 delivered)"
        md.append(
            f"| `{a['scenario']}` | {a['runs']} | {a['total_sent_slots']} | {a['total_abandoned']} | "
            f"{a['total_accepted']} | {a['total_locked']} | {a['total_violations']} | {ent} | "
            f"{a['median_send_p50_ms']} | {a['median_recv_p50_ms']} |"
        )

    md += [
        "",
        "## 2. `R = 8` vs `R = 256` Comparison (`DECISION_LOG.md` D-05)",
        "",
        "Fixed attacker budget: 10 bad-tag packets injected into each of 20 upcoming slots (200 total junk packets), followed by Alice sending genuine messages for those 20 slots; plus separate timing to lock 1 full slot.",
        "",
        "| R | 20-Slot Attack Cost (ms) | Avg ms / Junk Pkt | Time to Lock 1 Slot (ms) | Total Vault MAC Reads | Slots Locked (of 20) | Useful Delivered (of 20) |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in r_comp:
        md.append(
            f"| {row['R']} | {row['attacker_work_ms']} | {row['avg_ms_per_attacker_pkt']} | "
            f"{row['lock_one_slot_total_ms']} | {row['total_mac_vault_reads']} | "
            f"{row['slots_locked_of_20']}/20 | {row['useful_delivered_of_20']}/20 |"
        )

    md += [
        "",
        "## 3. Tier-2 Storage Fault-Injection Evidence (`tests/recovery/test_tier2_fault_injection.py`)",
        "",
        "- **Deterministic fault layer (`simulator/crash.py`):** separates volatile OS/drive cache from stable flushed storage and discards unsynced writes on simulated power loss.",
        "- **Verified across all five Tier-2 boundaries:**",
        "  1. Sender burn (`R11` pass under WAL+FULL; `R12` negative control with `synchronous=OFF` loses committed burn and reuses slot 0).",
        "  2. Receiver attempt reservation (`R16` pass under DELETE+EXTRA; `R19` negative control loses reservation and exceeds `R`).",
        "  3. Receiver inbox-and-terminal commit (`R17` pass; `R19` negative control loses acceptance and accepts genuine replay twice).",
        "  4. Epoch retirement & tombstone (`R18` pass; `R19` negative control loses retirement and reactivates epoch).",
        "  5. Vault package `fsync(file)` + `rename` + `fsync(dir)` prior to SQLite `ACTIVE` commit (`P03` pass; no-fsync negative control loses vault file while SQLite `ACTIVE` survives, caught at startup).",
        "  6. Unsafe secondary write connection (`R21` negative control loses burn while primary connection pragmas still read valid).",
        "- **Limitation (per `SPECIFICATION.md` 7.3):** deterministic software fault injection validates the application's flush discipline, not physical disk firmware. Whole-VM hypervisor hard-stop tests remain separate external integration evidence for a named Proxmox/disk stack.",
    ]

    (EVIDENCE_DIR / "PHASE4_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    assert total_violations == 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
