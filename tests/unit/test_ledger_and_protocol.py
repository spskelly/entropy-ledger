"""Comprehensive Phase 3 unit & adversarial tests covering ledger, Endpoint, relay, and CLI."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
import pytest

from entropy_ledger.authentication import compute_tag
from entropy_ledger.cli import main as cli_main
from entropy_ledger.framing import (
    DIR_A_TO_B,
    DIR_B_TO_A,
    FRAME_SIZE,
    PACKET_SIZE,
    PacketHeader,
    build_packet,
)
from entropy_ledger.ledger import (
    AuthorityError,
    EpochStateError,
    InstallationMismatchError,
    LedgerConfigError,
    LedgerCorruptionError,
    ProcessLockError,
    open_validated_write_connection,
)
from entropy_ledger.otp import xor_exact
from entropy_ledger.protocol import Endpoint
from entropy_ledger.provisioning import ROLE_A, ROLE_B, provision_test_pair
from entropy_ledger.relay import HttpRelayClient, HttpRelayServer, InMemoryRelay


def _setup_pair(tmp_path: Path, slots: int = 8, max_r: int = 4, durable_mode: str = "wal"):
    pair = provision_test_pair(tmp_path / "prov", slots=slots)
    install_a = tmp_path / "install_a.id"
    install_b = tmp_path / "install_b.id"
    alice = Endpoint(
        tmp_path / "alice_ledger",
        local_role=ROLE_A,
        install_id_path=install_a,
        max_attempts_r=max_r,
        durable_mode=durable_mode,
    )
    bob = Endpoint(
        tmp_path / "bob_ledger",
        local_role=ROLE_B,
        install_id_path=install_b,
        max_attempts_r=max_r,
        durable_mode=durable_mode,
    )
    alice.import_epoch(pair.alice_path, set_as_default_send=True)
    bob.import_epoch(pair.bob_path, set_as_default_send=True)
    return pair, alice, bob


def test_bidirectional_http_relay_and_cli_smoke(tmp_path: Path) -> None:
    server = HttpRelayServer("127.0.0.1", 0)
    server.start()
    try:
        # Provision via CLI
        prov_dir = tmp_path / "prov"
        assert cli_main(["provision", "--slots", "4", "--output", str(prov_dir)]) == 0
        alice_pkg = next(prov_dir.glob("alice_*.vault"))
        bob_pkg = next(prov_dir.glob("bob_*.vault"))

        alice_dir = tmp_path / "alice"
        bob_dir = tmp_path / "bob"
        assert cli_main(["--ledger", str(alice_dir), "init", "--role", "alice", "--package", str(alice_pkg)]) == 0
        assert cli_main(["--ledger", str(bob_dir), "init", "--role", "bob", "--package", str(bob_pkg)]) == 0

        # Send via HTTP relay and receive
        assert cli_main([
            "--ledger", str(alice_dir), "--relay", server.base_url, "--peer", "bob",
            "send", "--text", "hello from alice",
        ]) == 0
        assert cli_main([
            "--ledger", str(bob_dir), "--relay", server.base_url, "--me", "bob",
            "receive",
        ]) == 0

        with Endpoint(bob_dir) as bob:
            inbox = bob.get_inbox()
            assert len(inbox) == 1
            assert inbox[0]["plaintext"] == "hello from alice"
            assert inbox[0]["slot_index"] == 0
    finally:
        server.stop()


def test_C04_C05_N01_N02_N03_N04_N05_protocol_and_relay_properties(tmp_path: Path) -> None:
    pair, alice, bob = _setup_pair(tmp_path, slots=6, max_r=3)
    relay = InMemoryRelay()
    try:
        # C05: same plaintext twice allocates distinct slots
        r0 = alice.send("same text", transport=relay, recipient="bob")
        r1 = alice.send("same text", transport=relay, recipient="bob")
        assert r0.status == "SEALED_AND_SUBMITTED" and r0.slot_index == 0
        assert r1.status == "SEALED_AND_SUBMITTED" and r1.slot_index == 1

        # N02: reorder + duplicate + delay -> at-most-once inbox in slot order
        queued = relay.drain("bob")
        assert len(queued) == 2
        pkt0, pkt1 = queued[0], queued[1]
        # Deliver pkt1 first (creates gap at slot 0), duplicate pkt1, then deliver pkt0
        assert bob.receive_packet(pkt1).status == "ACCEPTED"
        assert bob.receive_packet(pkt1).status == "REJECTED_INELIGIBLE"
        assert [m["slot_index"] for m in bob.get_inbox()] == [1]  # Gap at 0 not synthesized
        assert bob.receive_packet(pkt0).status == "ACCEPTED"
        assert [m["slot_index"] for m in bob.get_inbox()] == [0, 1]  # Gap filled in slot order

        # N03: malicious pre-injection on unused slot 4 locks slot after R=3 attempts
        bad_hdr = PacketHeader(direction=DIR_A_TO_B, epoch_id=pair.epoch_id, slot_index=4)
        junk = build_packet(bad_hdr, b"\xAA" * FRAME_SIZE, b"\xBB" * 16)
        assert bob.receive_packet(junk).status == "REJECTED_BAD_TAG"
        assert bob.receive_packet(junk).status == "REJECTED_BAD_TAG"
        o3 = bob.receive_packet(junk)
        assert o3.status == "LOCKED"
        assert o3.attempt_count == 3
        assert any(a["event_type"] == "SLOT_LOCKED" for a in bob.get_alerts())

        # N04 & C04: cross-direction, out-of-range, 2^64-1, bad length, unknown epoch -> zero writes
        audit_before = bob.ledger.count_audit_rows()
        bob_vault = bob.get_vault_reader(pair.epoch_id)
        assert bob_vault is not None
        reads_before = bob_vault.read_count

        bad_inputs = [
            b"short",
            b"\x00" * (PACKET_SIZE + 1),
            build_packet(PacketHeader(DIR_B_TO_A, pair.epoch_id, 0), b"\x00" * FRAME_SIZE, b"\x00" * 16),
            build_packet(PacketHeader(DIR_A_TO_B, pair.epoch_id, 6), b"\x00" * FRAME_SIZE, b"\x00" * 16),
            build_packet(PacketHeader(DIR_A_TO_B, pair.epoch_id, (1 << 64) - 1), b"\x00" * FRAME_SIZE, b"\x00" * 16),
            build_packet(PacketHeader(DIR_A_TO_B, b"\xFF" * 16, 0), b"\x00" * FRAME_SIZE, b"\x00" * 16),
        ]
        for b in bad_inputs:
            out = bob.receive_packet(b)
            assert out.status in ("REJECTED_STRUCTURAL", "REJECTED_INELIGIBLE")
        assert bob.ledger.count_audit_rows() == audit_before
        assert bob_vault.read_count == reads_before

        # N05: unconditional relay dequeue regardless of packet validity or MAC outcome
        r2 = alice.send("valid msg 2", transport=relay, recipient="bob")
        assert r2.slot_index == 2
        relay.inject_raw("bob", b"malformed")
        relay.inject_raw("bob", build_packet(PacketHeader(DIR_A_TO_B, pair.epoch_id, 5), b"\x01" * FRAME_SIZE, b"\x02" * 16))
        log_before = len(relay.request_log)
        outcomes = bob.receive_from_relay(relay, "bob")
        assert [o.status for o in outcomes] == ["ACCEPTED", "REJECTED_STRUCTURAL", "REJECTED_BAD_TAG"]
        # Relay saw exactly ONE unconditional DRAIN call BEFORE verification, zero per-packet acks!
        new_logs = relay.request_log[log_before:]
        assert len(new_logs) == 1
        assert new_logs[0].action == "DRAIN" and new_logs[0].packet_count == 3
        assert relay.peek_count("bob") == 0
    finally:
        alice.close()
        bob.close()


def test_X01_all_rejection_classes_and_critical_authenticated_format_reject(tmp_path: Path) -> None:
    """X01 + RF-04 + D-28: all rejection classes including crafted valid-MAC unparseable frame."""
    pair, alice, bob = _setup_pair(tmp_path, slots=4, max_r=2)
    try:
        bob_vault = bob.get_vault_reader(pair.epoch_id)
        assert bob_vault is not None

        # (d) Craft a valid-MAC packet whose decrypted plaintext frame has invalid type=99 (known TEST keys)
        secrets = bob_vault.read_slot(DIR_A_TO_B, 0)
        bad_frame = bytes([99, 0, 0]) + b"\x00" * 1021
        ct = xor_exact(bad_frame, secrets.pad)
        hdr = PacketHeader(DIR_A_TO_B, pair.epoch_id, 0)
        auth_in = build_packet(hdr, ct, b"\x00" * 16)[:1056]
        valid_tag = compute_tag(secrets.seed, secrets.mask, auth_in)
        forged_bad_frame_pkt = build_packet(hdr, ct, valid_tag)

        o = bob.receive_packet(forged_bad_frame_pkt)
        assert o.status == "REJECTED_AUTHENTICATED_FORMAT"
        assert o.critical_anomaly is True
        assert bob.get_inbox() == []
        assert bob.get_status()["critical_anomaly_count"] == 1

        # (c) Re-submitting to terminal REJECTED_AUTHENTICATED_FORMAT slot does ZERO MAC checks & ZERO writes
        reads_before = bob_vault.read_count
        audit_before = bob.ledger.count_audit_rows()
        o_again = bob.receive_packet(forged_bad_frame_pkt)
        assert o_again.status == "REJECTED_INELIGIBLE"
        assert bob_vault.read_count == reads_before
        assert bob.ledger.count_audit_rows() == audit_before
    finally:
        alice.close()
        bob.close()


def test_R23_audit_flood_zero_writes_on_precheck_discards(tmp_path: Path) -> None:
    """R23: 500 invalid/terminal packets produce ZERO audit rows and ZERO extra MAC checks."""
    pair, alice, bob = _setup_pair(tmp_path, slots=2, max_r=1)
    try:
        # Lock slot 0 with 1 bad tag
        junk = build_packet(PacketHeader(DIR_A_TO_B, pair.epoch_id, 0), b"\x11" * FRAME_SIZE, b"\x22" * 16)
        assert bob.receive_packet(junk).status == "LOCKED"

        audit_before = bob.ledger.count_audit_rows()
        reads_before = bob.get_vault_reader(pair.epoch_id).read_count  # type: ignore[union-attr]
        for _ in range(250):
            assert bob.receive_packet(junk).status == "REJECTED_INELIGIBLE"
            assert bob.receive_packet(b"badlen").status == "REJECTED_STRUCTURAL"

        assert bob.ledger.count_audit_rows() == audit_before
        assert bob.get_vault_reader(pair.epoch_id).read_count == reads_before  # type: ignore[union-attr]
    finally:
        alice.close()
        bob.close()


def test_R06_concurrent_in_process_send_callers_unique_slots(tmp_path: Path) -> None:
    """R06: 12 concurrent threads sending on one Endpoint allocate unique monotonic slots 0..11."""
    pair, alice, bob = _setup_pair(tmp_path, slots=20, max_r=4)
    relay = InMemoryRelay()
    results = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        res = alice.send(f"msg-{idx}", transport=relay, recipient="bob")
        with lock:
            results.append(res)

    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert all(r.status == "SEALED_AND_SUBMITTED" for r in results)
        slots = sorted(r.slot_index for r in results)
        assert slots == list(range(12))

        outcomes = bob.receive_from_relay(relay, "bob")
        assert len(outcomes) == 12
        assert all(o.status == "ACCEPTED" for o in outcomes)
    finally:
        alice.close()
        bob.close()


def test_R20_one_shot_construction_authority_and_op_id(tmp_path: Path) -> None:
    """R20: double construction refused BEFORE reading secrets; wrong op_id refused at seal."""
    pair, alice, bob = _setup_pair(tmp_path, slots=4, max_r=4)
    try:
        vault = alice.get_vault_reader(pair.epoch_id)
        assert vault is not None
        auth = alice.ledger.burn_next_slot(pair.epoch_id)
        frame = b"\x01\x00\x02hi" + b"\x00" * 1019

        # First construction succeeds and increments vault.read_count by 1
        reads_before = vault.read_count
        wire = alice.construct_once(auth, frame)
        assert vault.read_count == reads_before + 1

        # Second construction using same authority is refused BEFORE any secret read
        with pytest.raises(AuthorityError, match="already consumed"):
            alice.construct_once(auth, frame)
        assert vault.read_count == reads_before + 1

        # Wrong op_id is refused at durable seal
        with pytest.raises(AuthorityError, match="precondition"):
            alice.ledger.seal_slot(auth.epoch_id, auth.direction, auth.slot_index, "wrong-op-id", wire)

        # Correct op_id seals cleanly
        alice.ledger.seal_slot(auth.epoch_id, auth.direction, auth.slot_index, auth.op_id, wire)
    finally:
        alice.close()
        bob.close()


def test_R14_R15_R21_durability_factory_process_lock_and_install_binding(tmp_path: Path) -> None:
    """R14, R15, R21: pragma read-back, single write factory, OS lock across reset, install_id, raw lock."""
    pair, alice, bob = _setup_pair(tmp_path, slots=4, max_r=4, durable_mode="rollback")
    try:
        # R21: API refuses second write-capable connection
        with pytest.raises(LedgerConfigError, match="Second write-capable"):
            alice.ledger.request_write_connection()

        # R21: Prove SQLite's foreign_keys & synchronous are per-connection (raw conn defaults differ!)
        raw = sqlite3.connect(str(alice.ledger.db_path), isolation_level=None)
        try:
            raw_fk = int(raw.execute("PRAGMA foreign_keys").fetchone()[0])
            assert raw_fk == 0  # SQLite defaults foreign_keys OFF per connection!
        finally:
            raw.close()

        # R21 negative control: unsafe synchronous rejected by validating factory
        with pytest.raises(LedgerConfigError, match="durability pair mismatch"):
            open_validated_write_connection(
                alice.ledger.db_path, durable_mode="wal", force_unsafe_synchronous=0
            )

        # R14: OS process lock stays held across SQLite connection reset
        alice.ledger.reset_connection()
        assert alice.ledger.process_lock_held

        # R14: second OS process attempting to open the same ledger refuses to start!
        code = (
            "from pathlib import Path; from entropy_ledger.protocol import Endpoint; "
            f"Endpoint(Path({str(alice.ledger.ledger_dir)!r}), install_id_path=Path({str(tmp_path / 'install_a.id')!r}))"
        )
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        assert proc.returncode != 0
        assert "ProcessLockError" in proc.stderr or "locked" in proc.stderr

        # R15: low-level raw SQLite second writer blocked while first holds BEGIN IMMEDIATE
        c1 = sqlite3.connect(str(alice.ledger.db_path), isolation_level=None, timeout=0.1)
        c2 = sqlite3.connect(str(alice.ledger.db_path), isolation_level=None, timeout=0.1)
        try:
            c1.execute("BEGIN IMMEDIATE")
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                c2.execute("BEGIN IMMEDIATE")
            c1.execute("ROLLBACK")
        finally:
            c1.close()
            c2.close()
    finally:
        alice.close()
        bob.close()

    # R14: moved ledger (different install_id) refuses to start
    other_install = tmp_path / "other_install.id"
    other_install.write_text("0" * 32 + "\n", encoding="utf-8")
    with pytest.raises(InstallationMismatchError):
        Endpoint(tmp_path / "alice_ledger", install_id_path=other_install)


def test_R10_startup_detects_corrupt_ledger_and_cross_table_inconsistency(tmp_path: Path) -> None:
    """R10: startup refuses SEALED without outbox, ACCEPTED without inbox, or missing vault."""
    pair, alice, bob = _setup_pair(tmp_path, slots=4, max_r=4)
    relay = InMemoryRelay()
    alice.send("hello", transport=relay, recipient="bob")
    bob.receive_from_relay(relay, "bob")
    alice.close()
    bob.close()

    # Corrupt Alice DB: delete outbox row while leaving tx_slots SEALED (bypass FK on raw conn)
    raw = sqlite3.connect(str(tmp_path / "alice_ledger" / "ledger.db"))
    raw.execute("PRAGMA foreign_keys = OFF")
    raw.execute("DELETE FROM outbox")
    raw.commit()
    raw.close()

    with pytest.raises(LedgerCorruptionError, match="SEALED slot"):
        Endpoint(tmp_path / "alice_ledger", install_id_path=tmp_path / "install_a.id")

    # Corrupt Bob DB: delete inbox row while leaving rx_slots ACCEPTED
    raw_b = sqlite3.connect(str(tmp_path / "bob_ledger" / "ledger.db"))
    raw_b.execute("PRAGMA foreign_keys = OFF")
    raw_b.execute("DELETE FROM inbox")
    raw_b.commit()
    raw_b.close()

    with pytest.raises(LedgerCorruptionError, match="ACCEPTED slot"):
        Endpoint(tmp_path / "bob_ledger", install_id_path=tmp_path / "install_b.id")


def test_R09_R22_multi_epoch_replenishment_and_serialized_retirement(tmp_path: Path) -> None:
    """R09, R22, D-24, D-27: simultaneous ACTIVE epochs, serialized retirement waits on live op
    but NEVER deadlocks on durable abandoned BURNED slot, zero outbox sends or secret reads after retire."""
    pair1, alice, bob = _setup_pair(tmp_path / "run", slots=2, max_r=3)
    pair2 = provision_test_pair(tmp_path / "prov2", slots=3)
    relay = InMemoryRelay()
    try:
        # Leave slot 0 of epoch 1 durably BURNED (abandoned) to prove retirement does NOT deadlock on it!
        _ = alice.ledger.burn_next_slot(pair1.epoch_id)
        # Seal slot 1 of epoch 1 into outbox (not yet sent)
        r1 = alice.send("e1-slot1")
        assert r1.status == "SEALED_QUEUED" and r1.slot_index == 1
        # Epoch 1 send reserve is now exhausted (2/2), while Bob can still send on Epoch 1!
        assert alice.send("overflow").status == "EXHAUSTED"

        # Import Epoch 2 while Epoch 1 remains ACTIVE (D-27: no silent rollover until explicitly switched)
        alice.import_epoch(pair2.alice_path, set_as_default_send=False)
        bob.import_epoch(pair2.bob_path, set_as_default_send=True)
        assert alice.send("still-e1").status == "EXHAUSTED"
        alice.set_send_epoch(pair2.epoch_id)
        r2 = alice.send("e2-slot0", transport=relay, recipient="bob")
        assert r2.status == "SEALED_AND_SUBMITTED" and r2.epoch_id_hex == pair2.epoch_id.hex()

        # Bob sends on Epoch 1 while Alice is sending on Epoch 2 -> Alice still receives Epoch 1!
        rb1 = bob.send("from-bob-on-e1", epoch_id=pair1.epoch_id, transport=relay, recipient="alice")
        assert rb1.status == "SEALED_AND_SUBMITTED"
        assert [o.status for o in alice.receive_from_relay(relay, "alice")] == ["ACCEPTED"]

        # Test D-24 serialized retirement waiting on an in-flight receive operation on Epoch 1
        entered_mid_rx = threading.Event()
        release_mid_rx = threading.Event()
        retire_finished = threading.Event()

        def pause_mid_rx(_e: bytes, _d: int, _s: int) -> None:
            entered_mid_rx.set()
            release_mid_rx.wait(timeout=3.0)

        alice.on_after_rx_reserve_before_mac = pause_mid_rx
        rb2 = bob.send("from-bob-e1-slot1", epoch_id=pair1.epoch_id, transport=relay, recipient="alice")
        assert rb2.status == "SEALED_AND_SUBMITTED"
        pkt_for_alice = relay.drain("alice")[0]

        rx_result: list[str] = []
        t_rx = threading.Thread(target=lambda: rx_result.append(alice.receive_packet(pkt_for_alice).status))
        t_rx.start()
        assert entered_mid_rx.wait(timeout=2.0)

        t_ret = threading.Thread(target=lambda: (alice.retire_epoch(pair1.epoch_id), retire_finished.set()))
        t_ret.start()
        time.sleep(0.08)
        assert not retire_finished.is_set()  # Retirement waited for in-flight live receive!

        release_mid_rx.set()
        t_rx.join(timeout=3.0)
        t_ret.join(timeout=3.0)
        assert retire_finished.is_set()
        assert rx_result == ["ACCEPTED"]

        # After retirement commit: vault closed, zero outbox retransmissions for Epoch 1 (only ACTIVE Epoch 2 retried)
        assert alice.get_vault_reader(pair1.epoch_id) is None
        relay.drain("bob")  # clear earlier queue
        assert alice.retry_outbox(relay, "bob") == 1
        retried = relay.drain("bob")
        assert len(retried) == 1
        assert retried[0][8:24] == pair2.epoch_id  # Epoch 1 sealed packet was NOT sent!
        alice.retire_epoch(pair2.epoch_id)
        assert alice.retry_outbox(relay, "bob") == 0
        with pytest.raises(EpochStateError, match="RETIRED"):
            alice.import_epoch(pair1.alice_path)
    finally:
        alice.close()
        bob.close()


def test_P02_staged_crash_stays_inactive_and_is_replaceable(tmp_path: Path) -> None:
    """P02: crash between staging and SQLite activation leaves epoch inactive; re-import replaces STAGED."""
    pair = provision_test_pair(tmp_path / "prov", slots=2)
    alice = Endpoint(tmp_path / "alice_ledger", local_role=ROLE_A, install_id_path=tmp_path / "id_a")
    try:
        def crash_before_activate(_staged: Path) -> None:
            raise RuntimeError("simulated crash after staging before activation")

        with pytest.raises(RuntimeError, match="simulated crash"):
            alice.import_epoch(pair.alice_path, on_after_stage_before_activate=crash_before_activate)

        # No ACTIVE epoch after interrupted import
        assert alice.list_epochs() == []

        # Explicit re-import validates and activates cleanly
        alice.import_epoch(pair.alice_path, set_as_default_send=True)
        assert len(alice.list_epochs()) == 1
        assert alice.list_epochs()[0]["status"] == "ACTIVE"
    finally:
        alice.close()
