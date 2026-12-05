"""Hypothesis stateful tests and TLA+ next-state trace checker (Phase 3)."""

from __future__ import annotations

import tempfile
from pathlib import Path
from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from entropy_ledger.framing import DIR_A_TO_B, FRAME_SIZE, PacketHeader, build_packet
from entropy_ledger.protocol import Endpoint, PublicTraceEvent
from entropy_ledger.provisioning import ROLE_A, ROLE_B, provision_test_pair
from entropy_ledger.relay import InMemoryRelay


def verify_trace_against_tla_next_state(events: list[PublicTraceEvent], max_r: int) -> None:
    """Validate an Endpoint public trace against the legal transitions of formal/Protocol.tla."""
    epoch_status: dict[tuple[str, str], str] = {}
    tx_state: dict[tuple[str, int, int], str] = {}
    rx_state: dict[tuple[str, int, int], str] = {}
    rx_attempts: dict[tuple[str, int, int], int] = {}
    rx_reserved: set[tuple[str, int, int]] = set()
    constructions: dict[tuple[str, int, int], int] = {}
    accepts: dict[tuple[str, int, int], int] = {}
    mac_checks: dict[tuple[str, int, int], int] = {}

    for ev in events:
        ep_key = (ev.role, ev.epoch_id_hex or "")
        slot_key = (ev.epoch_id_hex or "", ev.direction or 0, ev.slot_index or 0)

        if ev.kind == "STAGE_EPOCH":
            assert epoch_status.get(ep_key, "ABSENT") in ("ABSENT", "STAGED")
            epoch_status[ep_key] = "STAGED"
        elif ev.kind == "ACTIVATE_EPOCH":
            assert epoch_status.get(ep_key) == "STAGED"
            epoch_status[ep_key] = "ACTIVE"
        elif ev.kind == "RETIRE_EPOCH":
            assert epoch_status.get(ep_key) == "ACTIVE"
            epoch_status[ep_key] = "RETIRED"
        elif ev.kind == "SENDER_BURN":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert tx_state.get(slot_key, "FREE") == "FREE"
            tx_state[slot_key] = "BURNED"
        elif ev.kind == "SENDER_CONSTRUCT":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert tx_state.get(slot_key) == "BURNED"
            constructions[slot_key] = constructions.get(slot_key, 0) + 1
            assert constructions[slot_key] <= 1  # S1
        elif ev.kind == "SENDER_SEAL":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert tx_state.get(slot_key) == "BURNED"
            tx_state[slot_key] = "SEALED"
        elif ev.kind == "SENDER_TRANSMIT":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert tx_state.get(slot_key) == "SEALED"  # S2
        elif ev.kind == "RX_RESERVE":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert rx_state.get(slot_key, "OPEN") == "OPEN"
            cnt = rx_attempts.get(slot_key, 0)
            assert cnt < max_r
            rx_attempts[slot_key] = cnt + 1
            rx_reserved.add(slot_key)
        elif ev.kind == "RX_MAC_CHECK":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert slot_key in rx_reserved  # S5c
            rx_reserved.remove(slot_key)
            assert rx_state.get(slot_key, "OPEN") == "OPEN"  # H3
            mac_checks[slot_key] = mac_checks.get(slot_key, 0) + 1
            assert mac_checks[slot_key] <= max_r  # H2
        elif ev.kind == "RX_FAIL_OUTCOME":
            assert epoch_status.get(ep_key) == "ACTIVE"
            if ev.detail == "LOCKED":
                rx_state[slot_key] = "LOCKED"
        elif ev.kind == "RX_ACCEPT":
            assert epoch_status.get(ep_key) == "ACTIVE"
            assert rx_state.get(slot_key, "OPEN") == "OPEN"
            rx_state[slot_key] = "ACCEPTED"
            accepts[slot_key] = accepts.get(slot_key, 0) + 1
            assert accepts[slot_key] <= 1  # H1
        elif ev.kind == "RX_REJECTED_AUTH_FORMAT":
            assert epoch_status.get(ep_key) == "ACTIVE"
            rx_state[slot_key] = "REJECTED_AUTHENTICATED_FORMAT"


class PairwiseProtocolStateMachine(RuleBasedStateMachine):
    """Stateful Hypothesis model checking S1-S9, H1-H3, and TLA+ trace validity."""

    def __init__(self) -> None:
        super().__init__()
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.max_r = 3
        self.slots = 6
        self.pair = provision_test_pair(root / "prov", slots=self.slots)
        self.id_a = root / "id_a"
        self.id_b = root / "id_b"
        self.dir_a = root / "alice"
        self.dir_b = root / "bob"
        self.traces: list[PublicTraceEvent] = []

        self.alice = Endpoint(
            self.dir_a,
            local_role=ROLE_A,
            install_id_path=self.id_a,
            max_attempts_r=self.max_r,
            on_event=self.traces.append,
        )
        self.bob = Endpoint(
            self.dir_b,
            local_role=ROLE_B,
            install_id_path=self.id_b,
            max_attempts_r=self.max_r,
            on_event=self.traces.append,
        )
        self.alice.import_epoch(self.pair.alice_path, set_as_default_send=True)
        self.bob.import_epoch(self.pair.bob_path, set_as_default_send=True)

        self.relay = InMemoryRelay()
        self.captured_packets: list[bytes] = []
        self.expected_sent: dict[int, str] = {}
        self.accepted_ids: set[int] = set()
        self.retired_bob = False

    def teardown(self) -> None:
        self.alice.close()
        self.bob.close()
        self._tmp.cleanup()

    @rule(msg=st.text(alphabet="abc123 ", min_size=0, max_size=30))
    def alice_send(self, msg: str) -> None:
        res = self.alice.send(msg, transport=self.relay, recipient="bob")
        if res.status == "SEALED_AND_SUBMITTED":
            assert res.slot_index is not None
            assert res.slot_index not in self.expected_sent  # S1: never reuses slot
            self.expected_sent[res.slot_index] = msg
            for p in self.relay.drain("bob"):
                self.captured_packets.append(p)
        else:
            assert res.status == "EXHAUSTED"

    @rule(idx=st.integers(min_value=0, max_value=10))
    def deliver_captured_packet(self, idx: int) -> None:
        if not self.captured_packets:
            return
        pkt = self.captured_packets[idx % len(self.captured_packets)]
        out = self.bob.receive_packet(pkt)
        if out.status == "ACCEPTED":
            assert out.slot_index is not None
            assert out.slot_index not in self.accepted_ids  # H1
            assert out.plaintext == self.expected_sent[out.slot_index]  # S4
            self.accepted_ids.add(out.slot_index)

    @rule(slot=st.integers(min_value=0, max_value=5))
    def inject_bad_tag(self, slot: int) -> None:
        junk = build_packet(
            PacketHeader(DIR_A_TO_B, self.pair.epoch_id, slot),
            b"\xEE" * FRAME_SIZE,
            b"\xFF" * 16,
        )
        out = self.bob.receive_packet(junk)
        assert out.status != "ACCEPTED"  # No unauthenticated acceptance

    @rule()
    def restart_bob(self) -> None:
        self.bob.close()
        self.bob = Endpoint(
            self.dir_b,
            install_id_path=self.id_b,
            max_attempts_r=self.max_r,
            on_event=self.traces.append,
        )

    @rule()
    def retire_bob_epoch(self) -> None:
        if not self.retired_bob:
            self.bob.retire_epoch(self.pair.epoch_id)
            self.retired_bob = True

    @invariant()
    def check_invariants_and_tla_trace(self) -> None:
        inbox = self.bob.get_inbox()
        slot_indices = [m["slot_index"] for m in inbox]
        assert slot_indices == sorted(slot_indices)  # Slot presentation order
        assert len(slot_indices) == len(set(slot_indices))  # Inbox uniqueness (S4)
        assert set(slot_indices) == self.accepted_ids
        verify_trace_against_tla_next_state(self.traces, self.max_r)


TestPairwiseStateful = PairwiseProtocolStateMachine.TestCase
TestPairwiseStateful.settings = settings(max_examples=25, stateful_step_count=25, deadline=None)
