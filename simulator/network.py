"""Seeded adversarial network simulator for Phase 4 experiments (SPECIFICATION.md Section 12).

Logs only public identifiers, fault events, and outcomes — never secrets or plaintext.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from entropy_ledger.framing import DIR_A_TO_B, FRAME_SIZE, PACKET_SIZE, PacketHeader, build_packet
from entropy_ledger.relay import InMemoryRelay


@dataclass(slots=True)
class NetworkScenario:
    name: str
    drop_prob: float = 0.0
    burst_enter_prob: float = 0.0
    burst_exit_prob: float = 1.0
    dup_prob: float = 0.0
    reorder_prob: float = 0.0
    partition_start: int = -1
    partition_end: int = -1
    inject_per_step: int = 0
    inject_target_mode: str = "active"  # "active" or "random"


@dataclass(slots=True)
class NetworkStats:
    submitted: int = 0
    dropped: int = 0
    duplicated: int = 0
    reordered: int = 0
    injected: int = 0
    delivered_to_relay: int = 0
    fault_events: list[dict[str, Any]] = field(default_factory=list)


class AdversarialNetwork:
    """Seeded hostile transport wrapper implementing RelayTransport."""

    def __init__(self, scenario: NetworkScenario, seed: int) -> None:
        self._scenario = scenario
        self._rng = random.Random(seed)
        self._relay = InMemoryRelay(max_queue_size=100_000)
        self._delayed: dict[str, list[bytes]] = {}
        self._in_burst = False
        self._step = 0
        self.stats = NetworkStats()

    def advance_step(self, step: int) -> None:
        self._step = step
        if self._scenario.burst_enter_prob > 0:
            if not self._in_burst and self._rng.random() < self._scenario.burst_enter_prob:
                self._in_burst = True
            elif self._in_burst and self._rng.random() < self._scenario.burst_exit_prob:
                self._in_burst = False

    def submit(self, recipient: str, packet: bytes) -> str:
        assert len(packet) == PACKET_SIZE
        self.stats.submitted += 1
        sc = self._scenario

        # Partition window drops 100%
        if sc.partition_start <= self._step < sc.partition_end:
            self.stats.dropped += 1
            return f"dropped-partition-{self.stats.submitted}"

        # Burst or independent loss
        if self._in_burst or (sc.drop_prob > 0 and self._rng.random() < sc.drop_prob):
            self.stats.dropped += 1
            return f"dropped-{self.stats.submitted}"

        # Optional reorder (hold in delayed buffer to release out of order)
        if sc.reorder_prob > 0 and self._rng.random() < sc.reorder_prob:
            self._delayed.setdefault(recipient, []).append(packet)
            self.stats.reordered += 1
        else:
            self._relay.submit(recipient, packet)
            self.stats.delivered_to_relay += 1

        # Optional duplication
        if sc.dup_prob > 0 and self._rng.random() < sc.dup_prob:
            self._relay.submit(recipient, packet)
            self.stats.duplicated += 1
            self.stats.delivered_to_relay += 1

        return f"sim-{self.stats.submitted}"

    def inject_hostile_packets(
        self,
        recipient: str,
        epoch_id: bytes,
        target_slot: int,
        count: int,
        direction: int = DIR_A_TO_B,
    ) -> None:
        """Inject bad-tag packets targeting a known (epoch_id, direction, slot_index)."""
        for _ in range(count):
            hdr = PacketHeader(direction=direction, epoch_id=epoch_id, slot_index=target_slot)
            junk_ct = self._rng.randbytes(FRAME_SIZE)
            junk_tag = self._rng.randbytes(16)
            self._relay.submit(recipient, build_packet(hdr, junk_ct, junk_tag))
            self.stats.injected += 1

    def flush_delayed(self, recipient: str) -> None:
        buf = self._delayed.get(recipient)
        if not buf:
            return
        self._rng.shuffle(buf)
        for pkt in buf:
            self._relay.submit(recipient, pkt)
            self.stats.delivered_to_relay += 1
        buf.clear()

    def drain(self, recipient: str) -> list[bytes]:
        # Periodically release delayed packets out of order
        buf = self._delayed.get(recipient)
        if buf and (self._rng.random() < 0.5 or self._step >= self._scenario.partition_end):
            self.flush_delayed(recipient)
        return self._relay.drain(recipient)
