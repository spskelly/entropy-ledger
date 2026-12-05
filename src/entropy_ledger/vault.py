"""Restricted local secret access by directional slot (SPECIFICATION.md Sections 5.1 & 6)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from entropy_ledger.authentication import SEED_BYTES
from entropy_ledger.framing import VALID_DIRECTIONS
from entropy_ledger.provisioning import (
    MASK_BYTES,
    PAD_BYTES,
    SLOT_SECRET_BYTES,
    VaultManifest,
    validate_package_file,
)


class VaultAccessError(RuntimeError):
    """Raised on out-of-range slot access or invalid vault state."""


@dataclass(frozen=True, slots=True)
class SlotSecrets:
    pad: bytes
    seed: bytes
    mask: bytes

    def __repr__(self) -> str:
        # Never expose secret bytes in repr, exceptions, or logs
        return "SlotSecrets(pad=<REDACTED>, seed=<REDACTED>, mask=<REDACTED>)"


class VaultReader:
    """Read-only directional slot reader for a validated immutable vault package."""

    def __init__(
        self,
        package_path: Path,
        *,
        expected_role: str | None = None,
        bypass_integrity_check: bool = False,
    ) -> None:
        self._path = Path(package_path)
        manifest, data_offset = validate_package_file(
            self._path,
            expected_role=expected_role,
            bypass_integrity_check=bypass_integrity_check,
        )
        self._manifest = manifest
        self._data_offset = data_offset
        self._read_count = 0
        self._closed = False

    @property
    def manifest(self) -> VaultManifest:
        return self._manifest

    @property
    def read_count(self) -> int:
        """Number of slot secret reads performed (for R20/R22 test instrumentation)."""
        return self._read_count

    @property
    def path(self) -> Path:
        return self._path

    def close(self) -> None:
        self._closed = True

    def read_slot(self, direction: int, slot_index: int) -> SlotSecrets:
        """Read exact (P, S, B) secret bytes for (direction, slot_index)."""
        if self._closed:
            raise VaultAccessError("VaultReader is closed")
        if direction not in VALID_DIRECTIONS:
            raise VaultAccessError(f"Invalid direction: {direction!r}")
        if not isinstance(slot_index, int) or isinstance(slot_index, bool):
            raise VaultAccessError("slot_index must be an int")
        if not (0 <= slot_index < self._manifest.slots):
            raise VaultAccessError(
                f"slot_index out of range: {slot_index} not in [0, {self._manifest.slots})"
            )

        dir_offset = direction * self._manifest.slots * SLOT_SECRET_BYTES
        byte_offset = self._data_offset + dir_offset + (slot_index * SLOT_SECRET_BYTES)

        with open(self._path, "rb") as f:
            f.seek(byte_offset)
            raw = f.read(SLOT_SECRET_BYTES)
        if len(raw) != SLOT_SECRET_BYTES:
            raise VaultAccessError("Short read from vault package file")

        self._read_count += 1
        pad = raw[:PAD_BYTES]
        seed = raw[PAD_BYTES : PAD_BYTES + SEED_BYTES]
        mask = raw[PAD_BYTES + SEED_BYTES : SLOT_SECRET_BYTES]
        return SlotSecrets(pad=pad, seed=seed, mask=mask)

    def __repr__(self) -> str:
        return (
            f"VaultReader(epoch={self._manifest.epoch_id.hex()[:8]}..., "
            f"role={self._manifest.role}, slots={self._manifest.slots})"
        )
