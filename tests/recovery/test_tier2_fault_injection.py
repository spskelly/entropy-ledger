"""Phase 4 Tier-2 deterministic storage fault-injection tests (R11, R12, R16-R19, R21, P03)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest

from entropy_ledger.framing import DIR_A_TO_B, FRAME_SIZE, PacketHeader, build_packet
from entropy_ledger.ledger import (
    EpochStateError,
    LedgerCorruptionError,
    LedgerHooks,
)
from entropy_ledger.protocol import Endpoint
from entropy_ledger.provisioning import ROLE_A, ROLE_B, provision_test_pair
from entropy_ledger.relay import InMemoryRelay
from simulator.crash import FaultInjectingStorageLayer


def test_R11_R12_tier2_sender_burn_durable_vs_unsafe_control(tmp_path: Path) -> None:
    """R11: committed burn survives power loss under WAL+FULL.
    R12 (negative control): with synchronous=OFF, committed burn is lost and slot 0 is reused."""
    pair = provision_test_pair(tmp_path / "prov", slots=4)

    # --- R11: Required durable configuration (WAL + FULL) ---
    store_ok = FaultInjectingStorageLayer(tmp_path / "r11")
    dir_a = store_ok.live_dir / "alice"
    id_a = tmp_path / "id_r11"

    def flush_after_burn(_e: bytes, _d: int, _s: int) -> None:
        store_ok.flush_sqlite_if_durable(alice.ledger._require_conn(), "alice")

    alice = Endpoint(
        dir_a,
        local_role=ROLE_A,
        install_id_path=id_a,
        durable_mode="wal",
        hooks=LedgerHooks(on_after_burn_commit=flush_after_burn),
    )
    alice.import_epoch(pair.alice_path, set_as_default_send=True)
    store_ok.flush_all_to_stable()

    # Burn slot 0 (commits & flushes to stable), then sudden power loss before seal!
    _ = alice.ledger.burn_next_slot(pair.epoch_id)
    alice.close()
    store_ok.simulate_power_loss()

    with Endpoint(dir_a, install_id_path=id_a) as alice_rec:
        s0 = alice_rec.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 0)
        assert s0 is not None and s0["state"] == "BURNED"
        res = alice_rec.send("after-power-loss")
        assert res.slot_index == 1  # Slot 0 was NOT reused!

    # --- R12 negative control: synchronous=OFF loses committed burn -> slot 0 reused! ---
    store_bad = FaultInjectingStorageLayer(tmp_path / "r12")
    dir_bad = store_bad.live_dir / "alice"
    id_bad = tmp_path / "id_r12"

    def flush_unsafe(_e: bytes, _d: int, _s: int) -> None:
        store_bad.flush_sqlite_if_durable(alice_bad.ledger._require_conn(), "alice")

    alice_bad = Endpoint(
        dir_bad,
        local_role=ROLE_A,
        install_id_path=id_bad,
        durable_mode="wal",
        force_unsafe_synchronous=0,
        skip_readback=True,
        hooks=LedgerHooks(on_after_burn_commit=flush_unsafe),
    )
    alice_bad.import_epoch(pair.alice_path, set_as_default_send=True)
    store_bad.flush_all_to_stable()

    auth0 = alice_bad.ledger.burn_next_slot(pair.epoch_id)
    assert auth0.slot_index == 0
    assert store_bad.dropped_unsynced_count == 1  # Commit was NOT flushed!
    alice_bad.close()
    store_bad.simulate_power_loss()

    with Endpoint(dir_bad, install_id_path=id_bad) as alice_bad_rec:
        # Committed burn was lost -> slot 0 is FREE again and gets reused!
        assert alice_bad_rec.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 0) is None
        res_reused = alice_bad_rec.send("reuses-slot-0")
        assert res_reused.slot_index == 0


def test_R16_R17_R18_R19_tier2_receiver_reservation_inbox_retirement_and_controls(tmp_path: Path) -> None:
    """R16 (reservation), R17 (inbox+terminal), R18 (retirement+tombstone), R19 (unsafe receiver controls)."""
    pair = provision_test_pair(tmp_path / "prov", slots=4)
    relay = InMemoryRelay()
    with Endpoint(tmp_path / "alice", local_role=ROLE_A, install_id_path=tmp_path / "id_a") as a:
        a.import_epoch(pair.alice_path, set_as_default_send=True)
        a.send("genuine-slot-0", transport=relay, recipient="bob")
    pkt0 = relay.drain("bob")[0]
    junk1 = build_packet(PacketHeader(DIR_A_TO_B, pair.epoch_id, 1), b"\xAA" * FRAME_SIZE, b"\xBB" * 16)

    # --- R16, R17, R18 under required durable settings (rollback + EXTRA) ---
    store = FaultInjectingStorageLayer(tmp_path / "rx_ok")
    dir_b = store.live_dir / "bob"
    id_b = tmp_path / "id_b_ok"

    hooks = LedgerHooks(
        on_after_rx_reserve_commit=lambda *_: store.flush_sqlite_if_durable(bob.ledger._require_conn(), "bob"),
        on_after_rx_accept_commit=lambda *_: store.flush_sqlite_if_durable(bob.ledger._require_conn(), "bob"),
        on_after_retire_commit=lambda *_: store.flush_sqlite_if_durable(bob.ledger._require_conn(), "bob"),
    )
    bob = Endpoint(dir_b, local_role=ROLE_B, install_id_path=id_b, max_attempts_r=2, durable_mode="rollback", hooks=hooks)
    bob.import_epoch(pair.bob_path, set_as_default_send=True)
    store.flush_all_to_stable()

    # R16: reserve attempt on slot 1, then power loss
    assert bob.receive_packet(junk1).status == "REJECTED_BAD_TAG"
    bob.close()
    store.simulate_power_loss()
    bob = Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2, durable_mode="rollback", hooks=hooks)
    r1 = bob.ledger.get_rx_slot(pair.epoch_id, DIR_A_TO_B, 1)
    assert r1 is not None and r1["attempt_count"] == 1  # Reservation survived!

    # R17: accept pkt0 on slot 0, then power loss
    assert bob.receive_packet(pkt0).status == "ACCEPTED"
    bob.close()
    store.simulate_power_loss()
    bob = Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2, durable_mode="rollback", hooks=hooks)
    assert [m["plaintext"] for m in bob.get_inbox()] == ["genuine-slot-0"]
    assert bob.receive_packet(pkt0).status == "REJECTED_INELIGIBLE"  # No duplicate acceptance!

    # R18: retire epoch, then power loss -> stays RETIRED and re-import refused
    bob.retire_epoch(pair.epoch_id)
    bob.close()
    store.simulate_power_loss()
    with Endpoint(dir_b, install_id_path=id_b, max_attempts_r=2, durable_mode="rollback") as bob_after:
        assert bob_after.list_epochs()[0]["status"] == "RETIRED"
        with pytest.raises(EpochStateError, match="RETIRED"):
            bob_after.import_epoch(pair.bob_path)

    # --- R19 negative control: synchronous=OFF loses reservation (>R checks) & acceptance (repeat!) ---
    store_bad = FaultInjectingStorageLayer(tmp_path / "rx_bad")
    dir_bad = store_bad.live_dir / "bob"
    id_bad = tmp_path / "id_b_bad"

    hooks_bad = LedgerHooks(
        on_after_rx_reserve_commit=lambda *_: store_bad.flush_sqlite_if_durable(bob_bad.ledger._require_conn(), "bob"),
        on_after_rx_accept_commit=lambda *_: store_bad.flush_sqlite_if_durable(bob_bad.ledger._require_conn(), "bob"),
        on_after_retire_commit=lambda *_: store_bad.flush_sqlite_if_durable(bob_bad.ledger._require_conn(), "bob"),
    )
    bob_bad = Endpoint(
        dir_bad,
        local_role=ROLE_B,
        install_id_path=id_bad,
        max_attempts_r=1,
        durable_mode="wal",
        force_unsafe_synchronous=0,
        skip_readback=True,
        hooks=hooks_bad,
    )
    bob_bad.import_epoch(pair.bob_path, set_as_default_send=True)
    store_bad.flush_all_to_stable()

    ext_checks_s1 = 0
    ext_accepts_s0 = 0

    assert bob_bad.receive_packet(junk1).status == "LOCKED"
    ext_checks_s1 += 1
    assert bob_bad.receive_packet(pkt0).status == "ACCEPTED"
    ext_accepts_s0 += 1
    bob_bad.retire_epoch(pair.epoch_id)
    bob_bad.close()

    # Power loss discards unsynced commits!
    store_bad.simulate_power_loss()
    with Endpoint(dir_bad, install_id_path=id_bad, max_attempts_r=1) as bob_bad_rec:
        # Retirement was lost -> epoch is ACTIVE again!
        assert bob_bad_rec.list_epochs()[0]["status"] == "ACTIVE"
        # Reservation on slot 1 was lost -> 2nd check exceeds R=1!
        assert bob_bad_rec.receive_packet(junk1).status == "LOCKED"
        ext_checks_s1 += 1
        assert ext_checks_s1 == 2 > 1
        # Acceptance on slot 0 was lost -> pkt0 accepted a SECOND time!
        assert bob_bad_rec.receive_packet(pkt0).status == "ACCEPTED"
        ext_accepts_s0 += 1
        assert ext_accepts_s0 == 2


def test_R21_unsafe_secondary_write_connection_control(tmp_path: Path) -> None:
    """R21 negative control: unsafe secondary raw writer loses burn while primary pragmas still read valid."""
    pair = provision_test_pair(tmp_path / "prov", slots=4)
    store = FaultInjectingStorageLayer(tmp_path / "r21")
    dir_a = store.live_dir / "alice"
    id_a = tmp_path / "id_r21"

    alice = Endpoint(dir_a, local_role=ROLE_A, install_id_path=id_a, durable_mode="wal")
    alice.import_epoch(pair.alice_path, set_as_default_send=True)
    store.flush_all_to_stable()

    # Verify primary connection reads durable WAL + FULL + FK=1
    primary = alice.ledger._require_conn()
    assert str(primary.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
    assert int(primary.execute("PRAGMA synchronous").fetchone()[0]) == 2
    assert int(primary.execute("PRAGMA foreign_keys").fetchone()[0]) == 1

    # Bypass factory with an unsafe secondary raw connection (synchronous=OFF)
    raw = sqlite3.connect(str(alice.ledger.db_path), isolation_level=None)
    raw.execute("PRAGMA synchronous = 0")
    raw.execute("BEGIN IMMEDIATE")
    raw.execute("UPDATE tx_cursors SET next_slot = 1 WHERE epoch_id = ? AND dir = 0", (pair.epoch_id,))
    raw.execute(
        "INSERT INTO tx_slots(epoch_id, dir, slot_index, state, owner_token, op_id) "
        "VALUES (?, 0, 0, 'BURNED', 'tok', 'op')",
        (pair.epoch_id,),
    )
    raw.execute("COMMIT")
    assert not store.flush_sqlite_if_durable(raw, "alice")  # Unsafe commit NOT flushed!
    raw.close()
    alice.close()

    store.simulate_power_loss()
    with Endpoint(dir_a, install_id_path=id_a) as alice_rec:
        # Secondary unsafe burn was lost even though primary connection had valid pragmas!
        assert alice_rec.ledger.get_tx_slot(pair.epoch_id, DIR_A_TO_B, 0) is None


def test_P03_tier2_vault_file_and_dir_fsync_before_activation(tmp_path: Path) -> None:
    """P03: synced vault survives power loss; negative control without file/dir fsync leaves ACTIVE with missing vault."""
    pair = provision_test_pair(tmp_path / "prov", slots=2)

    # --- Positive case: vault file + dir fsync BEFORE SQLite ACTIVE commit ---
    store_ok = FaultInjectingStorageLayer(tmp_path / "p03_ok")
    dir_ok = store_ok.live_dir / "alice"
    id_ok = tmp_path / "id_p03_ok"
    alice_ok = Endpoint(dir_ok, local_role=ROLE_A, install_id_path=id_ok)
    store_ok.flush_all_to_stable()

    def on_stage_ok(staged: Path) -> None:
        rel = staged.relative_to(store_ok.live_dir)
        assert store_ok.flush_vault_file_if_synced(rel, did_file_fsync=True, did_dir_fsync=True)

    alice_ok.import_epoch(pair.alice_path, set_as_default_send=True, on_after_stage_before_activate=on_stage_ok)
    store_ok.flush_sqlite_if_durable(alice_ok.ledger._require_conn(), "alice")
    alice_ok.close()
    store_ok.simulate_power_loss()

    with Endpoint(dir_ok, install_id_path=id_ok) as rec_ok:
        assert rec_ok.send("works-after-power-loss").status == "SEALED_QUEUED"

    # --- Negative control: vault NOT fsync'd before SQLite ACTIVE commit -> power loss loses vault! ---
    store_bad = FaultInjectingStorageLayer(tmp_path / "p03_bad")
    dir_bad = store_bad.live_dir / "alice"
    id_bad = tmp_path / "id_p03_bad"
    alice_bad = Endpoint(dir_bad, local_role=ROLE_A, install_id_path=id_bad)
    store_bad.flush_all_to_stable()

    def on_stage_no_fsync(staged: Path) -> None:
        rel = staged.relative_to(store_bad.live_dir)
        assert not store_bad.flush_vault_file_if_synced(rel, did_file_fsync=False, did_dir_fsync=False)

    alice_bad.import_epoch(
        pair.alice_path,
        set_as_default_send=True,
        do_file_fsync=False,
        do_dir_fsync=False,
        on_after_stage_before_activate=on_stage_no_fsync,
    )
    # SQLite ACTIVE commit IS flushed, but vault file was NOT flushed!
    store_bad.flush_sqlite_if_durable(alice_bad.ledger._require_conn(), "alice")
    alice_bad.close()
    store_bad.simulate_power_loss()

    # On reboot, ledger says ACTIVE but vault file disappeared -> startup detects and fails closed!
    with pytest.raises(LedgerCorruptionError, match="failed vault re-validation"):
        Endpoint(dir_bad, install_id_path=id_bad)
