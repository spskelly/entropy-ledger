"""UI-agnostic Endpoint facade orchestrating send, receive, retry, and epoch lifecycle.

Implements SPECIFICATION.md v0.3-draft Sections 6, 7, 8, 9 and decisions
D-22, D-23, D-24, D-26, D-27, D-28.
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from entropy_ledger.authentication import compute_tag, verify_tag
from entropy_ledger.framing import (
    FramingError,
    PacketHeader,
    build_packet,
    encode_plaintext_frame,
    parse_packet,
    parse_plaintext_frame,
)
from entropy_ledger.ledger import (
    DEFAULT_MAX_ATTEMPTS_R,
    AuthorityError,
    ConstructionAuthority,
    EpochStateError,
    Ledger,
    LedgerError,
    LedgerHooks,
    UncertainCommitError,
)
from entropy_ledger.otp import xor_exact
from entropy_ledger.provisioning import (
    ProvisioningError,
    atomic_write_file,
    validate_package_file,
)
from entropy_ledger.relay import RelayTransport, TransportError
from entropy_ledger.vault import VaultReader


@dataclass(frozen=True, slots=True)
class SendResult:
    status: str  # SEALED_AND_SUBMITTED | SEALED_QUEUED | UNCERTAIN_SEAL | ABANDONED | EXHAUSTED | EPOCH_INACTIVE | INVALID_PLAINTEXT
    epoch_id_hex: str | None = None
    direction: int | None = None
    slot_index: int | None = None
    receipt_id: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ReceiveOutcome:
    status: str  # ACCEPTED | REJECTED_STRUCTURAL | REJECTED_INELIGIBLE | REJECTED_BAD_TAG | LOCKED | REJECTED_AUTHENTICATED_FORMAT
    epoch_id_hex: str | None = None
    direction: int | None = None
    slot_index: int | None = None
    plaintext: str | None = None
    attempt_count: int = 0
    critical_anomaly: bool = False
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class PublicTraceEvent:
    """Public state transition event for UI subscribers and Phase 3 TLA+ trace checking.

    Never carries secret bytes or plaintext.
    """

    kind: str
    role: str
    epoch_id_hex: str | None = None
    direction: int | None = None
    slot_index: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Endpoint:
    """Single owning endpoint instance holding OS lock, sole SQLite writer, and VaultReaders."""

    def __init__(
        self,
        ledger_dir: Path,
        *,
        local_role: str | None = None,
        install_id_path: Path | None = None,
        max_attempts_r: int = DEFAULT_MAX_ATTEMPTS_R,
        durable_mode: str = "wal",
        hooks: LedgerHooks | None = None,
        on_event: Callable[[PublicTraceEvent], None] | None = None,
        force_unsafe_synchronous: int | None = None,
        skip_readback: bool = False,
        bypass_vault_revalidation: bool = False,
    ) -> None:
        self._ledger = Ledger(
            ledger_dir,
            local_role=local_role,
            install_id_path=install_id_path,
            max_attempts_r=max_attempts_r,
            durable_mode=durable_mode,
            hooks=hooks,
            force_unsafe_synchronous=force_unsafe_synchronous,
            skip_readback=skip_readback,
            bypass_vault_revalidation=bypass_vault_revalidation,
        )
        self._on_event = on_event
        self._trace_log: list[PublicTraceEvent] = []
        self._vaults: dict[bytes, VaultReader] = {}

        # Concurrency & D-24 serialized retirement synchronization:
        # Waits ONLY on in-memory live operations (_live_ops), NEVER durable BURNED/OPEN rows.
        self._coord_lock = threading.RLock()
        self._coord_cond = threading.Condition(self._coord_lock)
        self._live_ops: dict[bytes, int] = {}
        self._retiring_epochs: set[bytes] = set()
        self._send_alloc_lock = threading.Lock()
        self._rx_worker_lock = threading.Lock()

        # Optional test hooks for deterministic concurrency/retirement/crash testing
        self.on_after_construct: Callable[[bytes, int, int, bytes], None] | None = None
        self.on_after_rx_reserve_before_mac: Callable[[bytes, int, int], None] | None = None

        # Open VaultReaders for all already-ACTIVE epochs
        for ep in self._ledger.list_epochs():
            if ep["status"] == "ACTIVE":
                self._vaults[ep["epoch_id"]] = VaultReader(
                    Path(ep["vault_path"]),
                    expected_role=self._ledger.local_role,
                    bypass_integrity_check=bypass_vault_revalidation,
                )

    @property
    def role(self) -> str:
        return self._ledger.local_role

    @property
    def ledger(self) -> Ledger:
        return self._ledger

    @property
    def trace_log(self) -> list[PublicTraceEvent]:
        return list(self._trace_log)

    def get_vault_reader(self, epoch_id: bytes) -> VaultReader | None:
        return self._vaults.get(epoch_id)

    def close(self) -> None:
        with self._coord_lock:
            for v in self._vaults.values():
                v.close()
            self._vaults.clear()
        self._ledger.close()

    def __enter__(self) -> Endpoint:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _emit(
        self,
        kind: str,
        epoch_id: bytes | None = None,
        direction: int | None = None,
        slot_index: int | None = None,
        detail: str = "",
    ) -> None:
        ev = PublicTraceEvent(
            kind=kind,
            role=self.role,
            epoch_id_hex=epoch_id.hex() if epoch_id is not None else None,
            direction=direction,
            slot_index=slot_index,
            detail=detail,
        )
        self._trace_log.append(ev)
        if self._on_event is not None:
            self._on_event(ev)

    def _enter_live_op(self, epoch_id: bytes) -> bool:
        """Register an in-memory live operation for epoch_id; refuse if retiring or inactive."""
        with self._coord_lock:
            if epoch_id in self._retiring_epochs or epoch_id not in self._vaults:
                return False
            self._live_ops[epoch_id] = self._live_ops.get(epoch_id, 0) + 1
            return True

    def _leave_live_op(self, epoch_id: bytes) -> None:
        with self._coord_lock:
            remaining = self._live_ops.get(epoch_id, 0) - 1
            if remaining <= 0:
                self._live_ops.pop(epoch_id, None)
                self._coord_cond.notify_all()
            else:
                self._live_ops[epoch_id] = remaining

    # ------------------------------------------------------------------
    # Epoch import, staging, selection, and serialized retirement
    # ------------------------------------------------------------------

    def import_epoch(
        self,
        source_package_path: Path,
        *,
        set_as_default_send: bool = False,
        bypass_integrity_check: bool = False,
        do_file_fsync: bool = True,
        do_dir_fsync: bool = True,
        on_after_stage_before_activate: Callable[[Path], None] | None = None,
    ) -> dict[str, Any]:
        """Stage (atomic temp + fsync + rename + dir fsync), validate, and activate an epoch."""
        src = Path(source_package_path)
        manifest, _ = validate_package_file(
            src,
            expected_role=self._ledger.local_role,
            bypass_integrity_check=bypass_integrity_check,
        )
        # Refuse collision before overwriting an ACTIVE or RETIRED epoch's vault file
        for existing in self._ledger.list_epochs():
            if existing["epoch_id"] == manifest.epoch_id and existing["status"] in ("ACTIVE", "RETIRED"):
                raise EpochStateError(
                    f"Epoch {manifest.epoch_id.hex()[:12]} already {existing['status']}; import refused"
                )

        staged_path = self._ledger.vaults_dir / f"epoch_{manifest.epoch_id.hex()}.vault"
        atomic_write_file(
            staged_path,
            src.read_bytes(),
            do_file_fsync=do_file_fsync,
            do_dir_fsync=do_dir_fsync,
        )
        self._emit("STAGE_EPOCH", epoch_id=manifest.epoch_id)

        if on_after_stage_before_activate is not None:
            on_after_stage_before_activate(staged_path)

        # Re-validate the persisted staged package before SQLite activation
        staged_manifest, _ = validate_package_file(
            staged_path,
            expected_role=self._ledger.local_role,
            bypass_integrity_check=bypass_integrity_check,
        )
        self._ledger.activate_epoch(
            staged_manifest,
            staged_path,
            set_as_default_send=set_as_default_send,
        )
        with self._coord_lock:
            self._vaults[staged_manifest.epoch_id] = VaultReader(
                staged_path,
                expected_role=self._ledger.local_role,
                bypass_integrity_check=bypass_integrity_check,
            )
        self._emit("ACTIVATE_EPOCH", epoch_id=staged_manifest.epoch_id)
        return staged_manifest.to_public_dict()

    def set_send_epoch(self, epoch_id: bytes) -> None:
        self._ledger.set_default_send_epoch(epoch_id)

    def retire_epoch(self, epoch_id: bytes) -> None:
        """Serialized local epoch retirement (D-24 option a, AM-36).

        Blocks new operations on epoch_id, waits ONLY until in-memory live
        operations on epoch_id finish (never waits on durable BURNED/OPEN rows),
        commits RETIRED tombstone, and closes VaultReader so no future secret
        read can occur.
        """
        with self._coord_lock:
            self._retiring_epochs.add(epoch_id)
            while self._live_ops.get(epoch_id, 0) > 0:
                self._coord_cond.wait(timeout=0.05)
            try:
                self._ledger.retire_epoch(epoch_id)
                reader = self._vaults.pop(epoch_id, None)
                if reader is not None:
                    reader.close()
                self._emit("RETIRE_EPOCH", epoch_id=epoch_id)
            finally:
                self._retiring_epochs.discard(epoch_id)
                self._coord_cond.notify_all()

    # ------------------------------------------------------------------
    # Sender path (Section 7.1, D-22, D-24, D-27)
    # ------------------------------------------------------------------

    def construct_once(self, authority: ConstructionAuthority, frame_bytes: bytes) -> bytes:
        """Consume one-shot ConstructionAuthority BEFORE reading any secret byte (R20)."""
        epoch_id, direction, slot_index, _ = authority.consume()
        vault = self._vaults.get(epoch_id)
        if vault is None:
            raise EpochStateError("Cannot construct: epoch vault is not active")
        secrets = vault.read_slot(direction, slot_index)
        ciphertext = xor_exact(frame_bytes, secrets.pad)
        header = PacketHeader(direction=direction, epoch_id=epoch_id, slot_index=slot_index)
        auth_input = build_packet(header, ciphertext, b"\x00" * 16)[:1056]
        tag = compute_tag(secrets.seed, secrets.mask, auth_input)
        wire = build_packet(header, ciphertext, tag)
        self._emit("SENDER_CONSTRUCT", epoch_id=epoch_id, direction=direction, slot_index=slot_index)
        if self.on_after_construct is not None:
            self.on_after_construct(epoch_id, direction, slot_index, wire)
        return wire

    def send(
        self,
        text: str,
        *,
        epoch_id: bytes | None = None,
        transport: RelayTransport | None = None,
        recipient: str | None = None,
    ) -> SendResult:
        """Validate -> burn -> one-shot construct -> seal -> optional submit."""
        # Step 1: Validate plaintext locally via shared frame parser BEFORE allocation
        try:
            frame_bytes = encode_plaintext_frame(text)
        except FramingError as exc:
            return SendResult(status="INVALID_PLAINTEXT", detail=str(exc))

        target_epoch = epoch_id if epoch_id is not None else self._ledger.get_default_send_epoch_id()
        if target_epoch is None:
            return SendResult(status="EPOCH_INACTIVE", detail="No active default send epoch")

        with self._send_alloc_lock:
            if not self._enter_live_op(target_epoch):
                return SendResult(
                    status="EPOCH_INACTIVE",
                    epoch_id_hex=target_epoch.hex(),
                    detail="Epoch is inactive or retiring",
                )
            try:
                # Step 2: Burn durable slot -> mints one-shot ConstructionAuthority
                try:
                    authority = self._ledger.burn_next_slot(target_epoch)
                except EpochStateError as exc:
                    msg = str(exc)
                    st = "EXHAUSTED" if "exhausted" in msg.lower() else "EPOCH_INACTIVE"
                    return SendResult(status=st, epoch_id_hex=target_epoch.hex(), detail=msg)
                except UncertainCommitError as exc:
                    self._ledger.reset_connection()
                    self._emit("SENDER_BURN_UNCERTAIN", epoch_id=target_epoch, detail=str(exc))
                    return SendResult(
                        status="ABANDONED",
                        epoch_id_hex=target_epoch.hex(),
                        detail="Uncertain burn commit; slot abandoned without construction",
                    )

                self._emit(
                    "SENDER_BURN",
                    epoch_id=authority.epoch_id,
                    direction=authority.direction,
                    slot_index=authority.slot_index,
                )

                # Step 3: Consume one-shot authority & construct exact 1,072 wire bytes
                try:
                    wire_bytes = self.construct_once(authority, frame_bytes)
                except Exception as exc:
                    return SendResult(
                        status="ABANDONED",
                        epoch_id_hex=authority.epoch_id.hex(),
                        direction=authority.direction,
                        slot_index=authority.slot_index,
                        detail=f"Construction failed; burned slot abandoned: {exc}",
                    )

                # Step 4: Seal exact wire bytes into durable outbox
                try:
                    self._ledger.seal_slot(
                        authority.epoch_id,
                        authority.direction,
                        authority.slot_index,
                        authority.op_id,
                        wire_bytes,
                    )
                except UncertainCommitError as exc:
                    self._ledger.reset_connection()
                    return SendResult(
                        status="UNCERTAIN_SEAL",
                        epoch_id_hex=authority.epoch_id.hex(),
                        direction=authority.direction,
                        slot_index=authority.slot_index,
                        detail=f"Seal commit outcome uncertain; check status before resending ({exc})",
                    )
                except (LedgerError, AuthorityError, EpochStateError) as exc:
                    # Definitely-failed seal: discard wire_bytes, abandon slot (AM-37)
                    self._emit(
                        "SENDER_SEAL_FAIL",
                        epoch_id=authority.epoch_id,
                        direction=authority.direction,
                        slot_index=authority.slot_index,
                        detail=str(exc),
                    )
                    return SendResult(
                        status="ABANDONED",
                        epoch_id_hex=authority.epoch_id.hex(),
                        direction=authority.direction,
                        slot_index=authority.slot_index,
                        detail=f"Seal failed; wire bytes discarded and slot abandoned: {exc}",
                    )

                self._emit(
                    "SENDER_SEAL",
                    epoch_id=authority.epoch_id,
                    direction=authority.direction,
                    slot_index=authority.slot_index,
                )
            finally:
                self._leave_live_op(target_epoch)

        # Step 5: Optional immediate transmission (outside send_alloc_lock, gated by D-24 dispatch gate)
        receipt_id: str | None = None
        if transport is not None and recipient is not None:
            receipt_id = self._dispatch_sealed_packet(
                authority.epoch_id,
                authority.direction,
                authority.slot_index,
                wire_bytes,
                transport,
                recipient,
            )
            if receipt_id is not None:
                return SendResult(
                    status="SEALED_AND_SUBMITTED",
                    epoch_id_hex=authority.epoch_id.hex(),
                    direction=authority.direction,
                    slot_index=authority.slot_index,
                    receipt_id=receipt_id,
                )

        return SendResult(
            status="SEALED_QUEUED",
            epoch_id_hex=authority.epoch_id.hex(),
            direction=authority.direction,
            slot_index=authority.slot_index,
        )

    def _dispatch_sealed_packet(
        self,
        epoch_id: bytes,
        direction: int,
        slot_index: int,
        wire_bytes: bytes,
        transport: RelayTransport,
        recipient: str,
    ) -> str | None:
        """Initiate outbox transmission gated against D-24 retirement."""
        if not self._enter_live_op(epoch_id):
            return None
        try:
            receipt_id = transport.submit(recipient, wire_bytes)
            self._ledger.mark_outbox_submitted(epoch_id, direction, slot_index)
            self._emit(
                "SENDER_TRANSMIT",
                epoch_id=epoch_id,
                direction=direction,
                slot_index=slot_index,
            )
            return receipt_id
        except TransportError:
            return None
        finally:
            self._leave_live_op(epoch_id)

    def retry_outbox(self, transport: RelayTransport, recipient: str) -> int:
        """Retransmit committed outbox packets for ACTIVE epochs only (D-24)."""
        sent = 0
        for row in self._ledger.list_outbox(active_only=True):
            receipt = self._dispatch_sealed_packet(
                row["epoch_id"],
                int(row["dir"]),
                int(row["slot_index"]),
                bytes(row["wire_bytes"]),
                transport,
                recipient,
            )
            if receipt is not None:
                sent += 1
        return sent

    # ------------------------------------------------------------------
    # Receiver path (Section 7.2, D-06, D-24, D-28, AM-35, AM-40, AM-41)
    # ------------------------------------------------------------------

    def receive_packet(self, wire_bytes: bytes) -> ReceiveOutcome:
        """Process one received packet with strict pre-check, durable reservation,
        one-shot MAC check, and zero processing-dependent network response."""
        # Step 1: Structural validation (length checked first, zero durable writes)
        try:
            pkt = parse_packet(wire_bytes)
        except FramingError as exc:
            return ReceiveOutcome(status="REJECTED_STRUCTURAL", detail=str(exc))

        eid = pkt.header.epoch_id
        direction = pkt.header.direction
        slot_idx = pkt.header.slot_index

        with self._rx_worker_lock:
            # Zero-write eligibility check (non-ACTIVE, wrong dir, out-of-range, terminal)
            eligible, reason = self._ledger.check_rx_eligibility_readonly(eid, direction, slot_idx)
            if not eligible:
                return ReceiveOutcome(
                    status="REJECTED_INELIGIBLE",
                    epoch_id_hex=eid.hex(),
                    direction=direction,
                    slot_index=slot_idx,
                    detail=reason,
                )

            if not self._enter_live_op(eid):
                return ReceiveOutcome(
                    status="REJECTED_INELIGIBLE",
                    epoch_id_hex=eid.hex(),
                    direction=direction,
                    slot_index=slot_idx,
                    detail="EPOCH_RETIRING",
                )
            try:
                # Step 2: Durable attempt reservation -> mints one-shot ReceiveCheckAuthority
                rx_auth, status, attempt_count = self._ledger.reserve_rx_attempt(
                    eid, direction, slot_idx
                )
                if rx_auth is None:
                    return ReceiveOutcome(
                        status="LOCKED" if status == "LOCKED" else "REJECTED_INELIGIBLE",
                        epoch_id_hex=eid.hex(),
                        direction=direction,
                        slot_index=slot_idx,
                        attempt_count=attempt_count,
                        detail=status,
                    )

                self._emit("RX_RESERVE", epoch_id=eid, direction=direction, slot_index=slot_idx)
                if self.on_after_rx_reserve_before_mac is not None:
                    self.on_after_rx_reserve_before_mac(eid, direction, slot_idx)

                # Step 3: Consume one-shot receive-check authority BEFORE MAC verification
                rx_auth.consume()
                vault = self._vaults.get(eid)
                if vault is None:
                    return ReceiveOutcome(
                        status="REJECTED_INELIGIBLE",
                        epoch_id_hex=eid.hex(),
                        direction=direction,
                        slot_index=slot_idx,
                        attempt_count=attempt_count,
                        detail="VAULT_CLOSED",
                    )

                secrets = vault.read_slot(direction, slot_idx)
                tag_ok = verify_tag(secrets.seed, secrets.mask, pkt.auth_input, pkt.tag)
                self._emit(
                    "RX_MAC_CHECK",
                    epoch_id=eid,
                    direction=direction,
                    slot_index=slot_idx,
                    detail="PASS" if tag_ok else "FAIL",
                )

                if not tag_ok:
                    new_state = self._ledger.record_rx_bad_tag(
                        eid, direction, slot_idx, attempt_count
                    )
                    self._emit(
                        "RX_FAIL_OUTCOME",
                        epoch_id=eid,
                        direction=direction,
                        slot_index=slot_idx,
                        detail=new_state,
                    )
                    return ReceiveOutcome(
                        status="LOCKED" if new_state == "LOCKED" else "REJECTED_BAD_TAG",
                        epoch_id_hex=eid.hex(),
                        direction=direction,
                        slot_index=slot_idx,
                        attempt_count=attempt_count,
                        detail=f"attempts={attempt_count}/{self._ledger.max_attempts_r}",
                    )

                # Step 4: Valid tag -> decrypt and parse using shared plaintext frame parser
                plaintext_frame = xor_exact(pkt.ciphertext, secrets.pad)
                try:
                    plaintext = parse_plaintext_frame(plaintext_frame)
                except FramingError as exc:
                    self._ledger.commit_rx_authenticated_format_reject(
                        eid, direction, slot_idx, str(exc)
                    )
                    self._emit(
                        "RX_REJECTED_AUTH_FORMAT",
                        epoch_id=eid,
                        direction=direction,
                        slot_index=slot_idx,
                        detail="CRITICAL_ANOMALY",
                    )
                    return ReceiveOutcome(
                        status="REJECTED_AUTHENTICATED_FORMAT",
                        epoch_id_hex=eid.hex(),
                        direction=direction,
                        slot_index=slot_idx,
                        attempt_count=attempt_count,
                        critical_anomaly=True,
                        detail=f"CRITICAL SECURITY ANOMALY: valid MAC with unparseable frame ({exc}); inspect and retire epoch",
                    )

                self._ledger.commit_rx_accept(eid, direction, slot_idx, plaintext)
                self._emit("RX_ACCEPT", epoch_id=eid, direction=direction, slot_index=slot_idx)
                return ReceiveOutcome(
                    status="ACCEPTED",
                    epoch_id_hex=eid.hex(),
                    direction=direction,
                    slot_index=slot_idx,
                    plaintext=plaintext,
                    attempt_count=attempt_count,
                )
            finally:
                self._leave_live_op(eid)

    def receive_from_relay(self, transport: RelayTransport, recipient: str) -> list[ReceiveOutcome]:
        """Unconditionally drain relay FIRST, then verify locally (N05 / AM-35)."""
        blobs = transport.drain(recipient)
        return [self.receive_packet(blob) for blob in blobs]

    # ------------------------------------------------------------------
    # Read-only UI / Status Facade Queries
    # ------------------------------------------------------------------

    def get_status(self) -> dict[str, Any]:
        default_eid = self._ledger.get_default_send_epoch_id()
        epochs = self.list_epochs()
        alerts = self.get_alerts(limit=25)
        critical_count = sum(
            1 for a in alerts if a["event_type"] == "CRITICAL_REJECTED_AUTHENTICATED_FORMAT"
        )
        return {
            "role": self.role,
            "default_send_epoch_hex": default_eid.hex() if default_eid else None,
            "max_attempts_r": self._ledger.max_attempts_r,
            "epochs": epochs,
            "critical_anomaly_count": critical_count,
            "recent_alerts": alerts,
        }

    def list_epochs(self) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in ep.items() if k != "epoch_id"}
            for ep in self._ledger.list_epochs()
        ]

    def get_inbox(self, epoch_id: bytes | None = None) -> list[dict[str, Any]]:
        rows = self._ledger.list_inbox(epoch_id)
        return [
            {
                "epoch_id_hex": r["epoch_id"].hex(),
                "direction": int(r["dir"]),
                "slot_index": int(r["slot_index"]),
                "plaintext": r["plaintext"],
                "received_at": r["received_at"],
            }
            for r in rows
        ]

    def get_outbox(self, epoch_id: bytes | None = None) -> list[dict[str, Any]]:
        rows = self._ledger.list_outbox(epoch_id)
        return [
            {
                "epoch_id_hex": r["epoch_id"].hex(),
                "direction": int(r["dir"]),
                "slot_index": int(r["slot_index"]),
                "local_status": r["local_status"],
                "epoch_status": r["epoch_status"],
            }
            for r in rows
        ]

    def get_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._ledger.list_alerts(limit=limit)
        return [
            {
                "event_id": int(r["event_id"]),
                "event_type": r["event_type"],
                "epoch_id_hex": r["epoch_id"].hex() if r["epoch_id"] else None,
                "direction": r["dir"],
                "slot_index": r["slot_index"],
                "detail": r["detail"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
