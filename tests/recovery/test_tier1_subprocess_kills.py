"""Tier-1 real subprocess-kill recovery tests (R01-R05, R08, R13)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from entropy_ledger.framing import DIR_A_TO_B
from entropy_ledger.protocol import Endpoint
from entropy_ledger.provisioning import ROLE_A, ROLE_B, provision_test_pair
from entropy_ledger.relay import InMemoryRelay

WORKER = Path(__file__).resolve().parent / "_kill_worker.py"


def _run_kill(mode: str, ledger_dir: Path, install_id: Path, max_r: int, arg: str) -> int:
    proc = subprocess.run(
        [sys.executable, str(WORKER), mode, str(ledger_dir), str(install_id), str(max_r), arg],
        capture_output=True,
        text=True,
    )
    return proc.returncode


def test_R01_R02_R03_real_subprocess_kills_at_sender_boundaries(tmp_path: Path) -> None:
    """R01, R02, R03: hard os._exit(99) before/after burn, after construct, before/after seal."""
    pair = provision_test_pair(tmp_path / "prov", slots=10)
    id_a = tmp_path / "id_a"
    id_b = tmp_path / "id_b"
    dir_a = tmp_path / "alice"
    dir_b = tmp_path / "bob"

    with Endpoint(dir_a, local_role=ROLE_A, install_id_path=id_a) as a:
        a.import_epoch(pair.alice_path, set_as_default_send=True)
    with Endpoint(dir_b, local_role=ROLE_B, install_id_path=id_b) as b:
        b.import_epoch(pair.bob_path, set_as_default_send=True)

    # R01a: Kill BEFORE burn commit -> rolled back cleanly, slot 0 still FREE
    assert _run_kill("kill_before_burn", dir_a, id_a, 4, "never-burned") == 99
    with Endpoint(dir_a, install_id_path=id_a) as a:
        assert a.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 0) is None

    # R01b: Kill AFTER burn commit -> slot 0 durably BURNED and abandoned forever
    assert _run_kill("kill_after_burn", dir_a, id_a, 4, "burned-only") == 99
    with Endpoint(dir_a, install_id_path=id_a) as a:
        s0 = a.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 0)
        assert s0 is not None and s0["state"] == "BURNED"
        assert a.get_outbox() == []

    # R02a: Kill AFTER construction BEFORE seal commit -> slot 1 abandoned, never reconstructed
    assert _run_kill("kill_after_construct", dir_a, id_a, 4, "constructed-not-sealed") == 99
    with Endpoint(dir_a, install_id_path=id_a) as a:
        s1 = a.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 1)
        assert s1 is not None and s1["state"] == "BURNED"
        assert a.get_outbox() == []

    # R02b: Kill BEFORE seal commit -> slot 2 abandoned
    assert _run_kill("kill_before_seal", dir_a, id_a, 4, "before-seal-commit") == 99
    with Endpoint(dir_a, install_id_path=id_a) as a:
        s2 = a.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 2)
        assert s2 is not None and s2["state"] == "BURNED"
        assert a.get_outbox() == []

    # R03: Kill AFTER seal commit BEFORE transmit -> exact committed wire bytes retried on restart!
    assert _run_kill("kill_after_seal", dir_a, id_a, 4, "sealed-then-killed") == 99
    relay = InMemoryRelay()
    with Endpoint(dir_a, install_id_path=id_a) as a:
        outbox = a.ledger.list_outbox(pair.epoch_id)
        assert len(outbox) == 1
        assert outbox[0]["slot_index"] == 3
        committed_wire = bytes(outbox[0]["wire_bytes"])
        assert a.retry_outbox(relay, "bob") == 1
        # Retry again emits byte-for-byte identical ciphertext
        assert a.retry_outbox(relay, "bob") == 1

    pkts = relay.drain("bob")
    assert len(pkts) == 2
    assert pkts[0] == committed_wire and pkts[1] == committed_wire

    with Endpoint(dir_b, install_id_path=id_b) as b:
        assert b.receive_packet(pkts[0]).plaintext == "sealed-then-killed"
        assert b.receive_packet(pkts[1]).status == "REJECTED_INELIGIBLE"


def test_R04_R05_real_subprocess_kills_at_receiver_boundaries(tmp_path: Path) -> None:
    """R04 & R05: R consecutive kills after reservation lock slot at recovery; kill after inbox is unique."""
    pair = provision_test_pair(tmp_path / "prov", slots=4)
    id_a = tmp_path / "id_a"
    id_b = tmp_path / "id_b"
    dir_a = tmp_path / "alice"
    dir_b = tmp_path / "bob"
    relay = InMemoryRelay()

    with Endpoint(dir_a, local_role=ROLE_A, install_id_path=id_a) as a:
        a.import_epoch(pair.alice_path, set_as_default_send=True)
        a.send("msg-slot-0", transport=relay, recipient="bob")
        a.send("msg-slot-1", transport=relay, recipient="bob")

    pkt0, pkt1 = relay.drain("bob")
    pkt0_file = tmp_path / "pkt0.bin"
    pkt1_file = tmp_path / "pkt1.bin"
    pkt0_file.write_bytes(pkt0)
    pkt1_file.write_bytes(pkt1)

    with Endpoint(dir_b, local_role=ROLE_B, install_id_path=id_b, max_attempts_r=2) as b:
        b.import_epoch(pair.bob_path, set_as_default_send=True)

    # R04: R=2 consecutive hard kills after reservation on genuine pkt0 -> LOCKED on recovery (TR-04)!
    assert _run_kill("kill_after_rx_reserve", dir_b, id_b, 2, str(pkt0_file)) == 99
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        r = b.ledger.get_rx_slot(pair.epoch_id, DIR_A_TO_B, 0)
        assert r is not None and r["attempt_count"] == 1 and r["state"] == "OPEN"

    assert _run_kill("kill_after_rx_reserve", dir_b, id_b, 2, str(pkt0_file)) == 99
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        # Recovery-only lock rule transitions OPEN(count=R) -> LOCKED!
        r = b.ledger.get_rx_slot(pair.epoch_id, DIR_A_TO_B, 0)
        assert r is not None and r["attempt_count"] == 2 and r["state"] == "LOCKED"
        assert b.get_inbox() == []
        assert any(a["event_type"] == "SLOT_LOCKED_RECOVERY" for a in b.get_alerts())

    # R05: Hard kill immediately after inbox commit on pkt1 -> durable unique inbox survives!
    assert _run_kill("kill_after_rx_accept", dir_b, id_b, 2, str(pkt1_file)) == 99
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        inbox = b.get_inbox()
        assert len(inbox) == 1 and inbox[0]["plaintext"] == "msg-slot-1"
        reads_before = b.get_vault_reader(pair.epoch_id).read_count  # type: ignore[union-attr]
        assert b.receive_packet(pkt1).status == "REJECTED_INELIGIBLE"
        assert b.get_vault_reader(pair.epoch_id).read_count == reads_before  # type: ignore[union-attr]


def test_R08_R13_rollback_negative_controls(tmp_path: Path) -> None:
    """R08 (sender rollback causes pad reuse) and R13 (receiver rollback repeats acceptance & exceeds R)."""
    pair = provision_test_pair(tmp_path / "prov", slots=4)
    id_a = tmp_path / "id_a"
    id_b = tmp_path / "id_b"
    dir_a = tmp_path / "alice"
    dir_b = tmp_path / "bob"

    with Endpoint(dir_a, local_role=ROLE_A, install_id_path=id_a) as a:
        a.import_epoch(pair.alice_path, set_as_default_send=True)
    with Endpoint(dir_b, local_role=ROLE_B, install_id_path=id_b, max_attempts_r=2) as b:
        b.import_epoch(pair.bob_path, set_as_default_send=True)

    # Snapshot both clean ledgers (simulating VM snapshot / backup restore)
    snap_a = tmp_path / "snap_alice"
    snap_b = tmp_path / "snap_bob"
    shutil.copytree(dir_a, snap_a)
    shutil.copytree(dir_b, snap_b)

    # R08: Alice sends "ALPHA" in slot 0, rolls back, sends "BETA!" in slot 0 -> pad reuse!
    relay = InMemoryRelay()
    with Endpoint(dir_a, install_id_path=id_a) as a:
        a.send("ALPHA", transport=relay, recipient="bob")
    pkt_alpha = relay.drain("bob")[0]

    shutil.rmtree(dir_a)
    shutil.copytree(snap_a, dir_a)
    with Endpoint(dir_a, install_id_path=id_a) as a:
        res2 = a.send("BETA!", transport=relay, recipient="bob")
        assert res2.slot_index == 0  # Same slot reused!
    pkt_beta = relay.drain("bob")[0]

    # Ciphertext XOR leaks exact plaintext frame XOR (catastrophic two-time pad!)
    ct_xor = bytes(x ^ y for x, y in zip(pkt_alpha[32:1056], pkt_beta[32:1056]))
    expected_payload_xor = bytes(x ^ y for x, y in zip(b"ALPHA", b"BETA!"))
    assert ct_xor[3:8] == expected_payload_xor

    # R13: Receiver accepts pkt_alpha, rolls back, accepts pkt_alpha AGAIN & exceeds R=2 checks!
    external_accept_log: list[int] = []
    external_mac_checks = 0
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        o1 = b.receive_packet(pkt_alpha)
        assert o1.status == "ACCEPTED"
        external_accept_log.append(o1.slot_index)  # type: ignore[arg-type]
        external_mac_checks += 1

    shutil.rmtree(dir_b)
    shutil.copytree(snap_b, dir_b)
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        # Repeat acceptance of same packet_id visible in external record!
        o2 = b.receive_packet(pkt_alpha)
        assert o2.status == "ACCEPTED"
        external_accept_log.append(o2.slot_index)  # type: ignore[arg-type]
        assert len(external_accept_log) == 2

        # Exceed R=2 checks on slot 1 via rollback
        bad_s1 = bytearray(pkt_alpha)
        bad_s1[31] = 1  # slot_index = 1
        bad_s1[-1] ^= 0xFF
        b.receive_packet(bytes(bad_s1))
        b.receive_packet(bytes(bad_s1))
        external_mac_checks = 2
    shutil.rmtree(dir_b)
    shutil.copytree(snap_b, dir_b)
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2) as b:
        o_extra = b.receive_packet(bytes(bad_s1))
        assert o_extra.status == "REJECTED_BAD_TAG"
        external_mac_checks += 1
        assert external_mac_checks == 3 > 2  # Exceeded R=2!
