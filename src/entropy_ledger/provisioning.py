"""Provisioning, package validation, and atomic staging (SPECIFICATION.md Section 6).

TEST profile only in Phases 2-4. RESEARCH profile is refused until a reviewed
provisioning document exists (SPECIFICATION.md Section 2, DECISION_LOG D-15).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from entropy_ledger.framing import (
    DIR_A_TO_B,
    DIR_B_TO_A,
    EPOCH_ID_SIZE,
    FRAME_SIZE,
    MAX_SLOTS,
    MIN_SLOTS,
    TAG_SIZE,
)
from entropy_ledger.authentication import SEED_BYTES

VAULT_FILE_MAGIC = b"ELVLT001"
VAULT_FORMAT_VERSION = 1
INTEGRITY_DIGEST_SIZE = 32  # Private in-package SHA-256 accidental-corruption check

PAD_BYTES = FRAME_SIZE  # 1024
MASK_BYTES = TAG_SIZE  # 16
SLOT_SECRET_BYTES = PAD_BYTES + SEED_BYTES + MASK_BYTES  # 2112

ROLE_A = "A"
ROLE_B = "B"
VALID_ROLES = (ROLE_A, ROLE_B)

PROFILE_TEST = "TEST"
PROFILE_RESEARCH = "RESEARCH"


class ProvisioningError(ValueError):
    """Raised on invalid provisioning parameters, role mismatch, or package corruption."""


@dataclass(frozen=True, slots=True)
class VaultManifest:
    format_version: int
    epoch_id: bytes
    role: str
    slots: int
    profile: str
    source_provenance: str
    package_binding_id: str

    @property
    def send_direction(self) -> int:
        return DIR_A_TO_B if self.role == ROLE_A else DIR_B_TO_A

    @property
    def recv_direction(self) -> int:
        return DIR_B_TO_A if self.role == ROLE_A else DIR_A_TO_B

    def to_public_dict(self) -> dict[str, object]:
        return {
            "format_version": self.format_version,
            "epoch_id_hex": self.epoch_id.hex(),
            "role": self.role,
            "slots": self.slots,
            "profile": self.profile,
            "source_provenance": self.source_provenance,
            "package_binding_id": self.package_binding_id,
            "layout": {
                "pad_bytes": PAD_BYTES,
                "seed_bytes": SEED_BYTES,
                "mask_bytes": MASK_BYTES,
                "slot_bytes": SLOT_SECRET_BYTES,
            },
        }


@dataclass(frozen=True, slots=True)
class ProvisionedPair:
    epoch_id: bytes
    slots: int
    profile: str
    alice_path: Path
    bob_path: Path
    alice_manifest: VaultManifest
    bob_manifest: VaultManifest


def fsync_file(path: Path) -> None:
    """Flush a file's contents to stable storage."""
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_dir(directory: Path) -> None:
    """Flush directory entry metadata where the OS supports directory fsync."""
    if os.name == "nt":
        # Windows does not allow os.open on directories; NTFS metadata durability
        # for atomic rename is handled by ReplaceFile/MoveFileEx flush semantics.
        return
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_file(
    target_path: Path,
    data: bytes,
    *,
    do_file_fsync: bool = True,
    do_dir_fsync: bool = True,
    on_before_rename: Callable[[Path], None] | None = None,
) -> None:
    """Atomically persist a file via temp write + fsync(file) + rename + fsync(dir)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_name(f".{target_path.name}.{os.urandom(8).hex()}.tmp")
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            if do_file_fsync:
                os.fsync(f.fileno())
        if on_before_rename is not None:
            on_before_rename(tmp_path)
        os.replace(tmp_path, target_path)
        if do_dir_fsync:
            fsync_dir(target_path.parent)
    except BaseException:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _shared_core_bytes(epoch_id: bytes, slots: int, profile: str) -> bytes:
    """Canonical shared manifest fields identical across Alice and Bob packages."""
    core = {
        "format_version": VAULT_FORMAT_VERSION,
        "epoch_id_hex": epoch_id.hex(),
        "slots": slots,
        "profile": profile,
        "layout": {
            "pad_bytes": PAD_BYTES,
            "seed_bytes": SEED_BYTES,
            "mask_bytes": MASK_BYTES,
            "slot_bytes": SLOT_SECRET_BYTES,
        },
    }
    return json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compute_private_integrity(
    manifest_bytes: bytes,
    shared_core: bytes,
    secret_payload: bytes,
) -> tuple[bytes, bytes]:
    """Compute private in-package accidental-corruption digests.

    Returns (shared_secret_digest, package_digest).
    These values stay strictly inside secret packages and MUST NEVER be logged,
    exported, or published (SPECIFICATION.md Section 6).
    """
    shared_digest = hashlib.sha256(b"EL-SHARED-CORE-V1|" + shared_core + secret_payload).digest()
    pkg_digest = hashlib.sha256(
        b"EL-PACKAGE-V1|" + manifest_bytes + shared_digest
    ).digest()
    return shared_digest, pkg_digest


def serialize_vault_package(manifest: VaultManifest, secret_payload: bytes) -> bytes:
    """Encode a complete role-specific vault package with private integrity digests."""
    expected_secret_len = 2 * manifest.slots * SLOT_SECRET_BYTES
    if len(secret_payload) != expected_secret_len:
        raise ProvisioningError(
            f"Secret payload length mismatch: {len(secret_payload)} != {expected_secret_len}"
        )
    manifest_bytes = json.dumps(
        manifest.to_public_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    shared_core = _shared_core_bytes(manifest.epoch_id, manifest.slots, manifest.profile)
    shared_digest, pkg_digest = _compute_private_integrity(
        manifest_bytes, shared_core, secret_payload
    )
    header = (
        VAULT_FILE_MAGIC
        + struct.pack(">I", len(manifest_bytes))
        + manifest_bytes
        + shared_digest
        + pkg_digest
    )
    return header + secret_payload


def parse_and_validate_package_bytes(
    raw: bytes,
    *,
    expected_role: str | None = None,
    bypass_integrity_check: bool = False,
) -> tuple[VaultManifest, int, bytes]:
    """Validate a vault package byte blob.

    Returns (manifest, secret_data_offset, shared_secret_digest).
    `bypass_integrity_check=True` is strictly for the P01 negative control test.
    Never includes secret bytes or digests in error messages.
    """
    if len(raw) < len(VAULT_FILE_MAGIC) + 4 + (2 * INTEGRITY_DIGEST_SIZE):
        raise ProvisioningError("Vault package is truncated")
    if raw[: len(VAULT_FILE_MAGIC)] != VAULT_FILE_MAGIC:
        raise ProvisioningError("Invalid vault package magic")

    manifest_len = struct.unpack_from(">I", raw, len(VAULT_FILE_MAGIC))[0]
    manifest_start = len(VAULT_FILE_MAGIC) + 4
    manifest_end = manifest_start + manifest_len
    digests_end = manifest_end + (2 * INTEGRITY_DIGEST_SIZE)
    if digests_end > len(raw):
        raise ProvisioningError("Vault package header is truncated")

    manifest_bytes = raw[manifest_start:manifest_end]
    try:
        doc = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProvisioningError("Vault manifest is malformed JSON") from exc

    if not isinstance(doc, dict):
        raise ProvisioningError("Vault manifest must be a JSON object")

    fmt_ver = doc.get("format_version")
    if fmt_ver != VAULT_FORMAT_VERSION:
        raise ProvisioningError(f"Unsupported vault format version: {fmt_ver!r}")

    role = doc.get("role")
    if role not in VALID_ROLES:
        raise ProvisioningError(f"Invalid package role: {role!r}")
    if expected_role is not None and role != expected_role:
        raise ProvisioningError(
            f"Role mismatch: package role {role!r} != endpoint local role {expected_role!r}"
        )

    slots = doc.get("slots")
    if not isinstance(slots, int) or isinstance(slots, bool) or not (MIN_SLOTS <= slots <= MAX_SLOTS):
        raise ProvisioningError(f"Invalid slot count N: {slots!r} (must be 1..2^63-1)")

    epoch_hex = doc.get("epoch_id_hex")
    if not isinstance(epoch_hex, str) or len(epoch_hex) != EPOCH_ID_SIZE * 2:
        raise ProvisioningError("Invalid epoch_id_hex in manifest")
    try:
        epoch_id = bytes.fromhex(epoch_hex)
    except ValueError as exc:
        raise ProvisioningError("Non-hex epoch_id_hex in manifest") from exc

    profile = doc.get("profile")
    if profile == PROFILE_RESEARCH:
        raise ProvisioningError(
            "RESEARCH profile is refused until a reviewed physical-entropy provisioning procedure is approved (D-15)"
        )
    if profile != PROFILE_TEST:
        raise ProvisioningError(f"Unsupported assurance profile: {profile!r}")

    layout = doc.get("layout")
    expected_layout = {
        "pad_bytes": PAD_BYTES,
        "seed_bytes": SEED_BYTES,
        "mask_bytes": MASK_BYTES,
        "slot_bytes": SLOT_SECRET_BYTES,
    }
    if layout != expected_layout:
        raise ProvisioningError("Vault layout metadata does not match v1 specification")

    binding_id = doc.get("package_binding_id")
    if not isinstance(binding_id, str) or len(binding_id) != 32:
        raise ProvisioningError("Invalid non-secret package_binding_id")
    try:
        bytes.fromhex(binding_id)
    except ValueError as exc:
        raise ProvisioningError("Non-hex package_binding_id") from exc

    provenance = doc.get("source_provenance")
    if not isinstance(provenance, str) or not provenance:
        raise ProvisioningError("Missing source_provenance")

    expected_secret_len = 2 * slots * SLOT_SECRET_BYTES
    actual_secret_len = len(raw) - digests_end
    if actual_secret_len != expected_secret_len:
        raise ProvisioningError(
            f"Vault secret payload size mismatch: {actual_secret_len} != {expected_secret_len}"
        )

    stored_shared_digest = raw[manifest_end : manifest_end + INTEGRITY_DIGEST_SIZE]
    stored_pkg_digest = raw[manifest_end + INTEGRITY_DIGEST_SIZE : digests_end]
    secret_payload = raw[digests_end:]

    shared_core = _shared_core_bytes(epoch_id, slots, profile)
    if not bypass_integrity_check:
        calc_shared, calc_pkg = _compute_private_integrity(
            manifest_bytes, shared_core, secret_payload
        )
        if not (
            hmac.compare_digest(stored_shared_digest, calc_shared)
            and hmac.compare_digest(stored_pkg_digest, calc_pkg)
        ):
            raise ProvisioningError("Vault private integrity check failed (package corrupted)")

    manifest = VaultManifest(
        format_version=fmt_ver,
        epoch_id=epoch_id,
        role=role,
        slots=slots,
        profile=profile,
        source_provenance=provenance,
        package_binding_id=binding_id,
    )
    return manifest, digests_end, stored_shared_digest


def validate_package_file(
    package_path: Path,
    *,
    expected_role: str | None = None,
    bypass_integrity_check: bool = False,
) -> tuple[VaultManifest, int]:
    """Read and validate a vault package file from disk (without exposing digests)."""
    if not package_path.is_file():
        raise ProvisioningError(f"Vault package file not found: {package_path}")
    raw = package_path.read_bytes()
    manifest, offset, _ = parse_and_validate_package_bytes(
        raw,
        expected_role=expected_role,
        bypass_integrity_check=bypass_integrity_check,
    )
    return manifest, offset


def provision_test_pair(
    output_dir: Path,
    slots: int,
    *,
    profile: str = PROFILE_TEST,
    entropy_fn: Callable[[int], bytes] | None = None,
    source_provenance: str = "TEST_SYNTHETIC_OS_URANDOM",
) -> ProvisionedPair:
    """Provision matched Alice (A) and Bob (B) vault packages for TEST profile.

    - epoch_id is drawn from OS CSPRNG (`os.urandom(16)`), never from vault entropy.
    - Both packages carry identical directional secrets and identical (epoch_id, N, profile)
      with complementary roles A and B.
    - Both complete packages are verified against the same original shared core digest
      before returning.
    """
    if profile == PROFILE_RESEARCH:
        raise ProvisioningError(
            "RESEARCH profile cannot be provisioned until a reviewed provisioning procedure exists (SPECIFICATION.md Section 2)"
        )
    if profile != PROFILE_TEST:
        raise ProvisioningError(f"Unsupported profile: {profile!r}")
    if not isinstance(slots, int) or isinstance(slots, bool) or not (MIN_SLOTS <= slots <= MAX_SLOTS):
        raise ProvisioningError(f"slots must satisfy 1 <= N <= 2^63-1, got {slots!r}")

    output_dir.mkdir(parents=True, exist_ok=True)
    # epoch_id MUST come from OS CSPRNG, never from vault entropy (D-17)
    epoch_id = os.urandom(EPOCH_ID_SIZE)
    total_secret_bytes = 2 * slots * SLOT_SECRET_BYTES
    secret_bytes = entropy_fn(total_secret_bytes) if entropy_fn is not None else os.urandom(total_secret_bytes)
    if len(secret_bytes) != total_secret_bytes:
        raise ProvisioningError(
            f"Entropy source returned {len(secret_bytes)} bytes, expected {total_secret_bytes}"
        )

    alice_manifest = VaultManifest(
        format_version=VAULT_FORMAT_VERSION,
        epoch_id=epoch_id,
        role=ROLE_A,
        slots=slots,
        profile=profile,
        source_provenance=source_provenance,
        package_binding_id=os.urandom(16).hex(),
    )
    bob_manifest = VaultManifest(
        format_version=VAULT_FORMAT_VERSION,
        epoch_id=epoch_id,
        role=ROLE_B,
        slots=slots,
        profile=profile,
        source_provenance=source_provenance,
        package_binding_id=os.urandom(16).hex(),
    )

    alice_bytes = serialize_vault_package(alice_manifest, secret_bytes)
    bob_bytes = serialize_vault_package(bob_manifest, secret_bytes)

    alice_path = output_dir / f"alice_{epoch_id.hex()[:12]}.vault"
    bob_path = output_dir / f"bob_{epoch_id.hex()[:12]}.vault"

    atomic_write_file(alice_path, alice_bytes)
    atomic_write_file(bob_path, bob_bytes)

    # Verify both persisted packages against the same original shared digest
    a_man, _, a_shared = parse_and_validate_package_bytes(alice_path.read_bytes(), expected_role=ROLE_A)
    b_man, _, b_shared = parse_and_validate_package_bytes(bob_path.read_bytes(), expected_role=ROLE_B)
    if not hmac.compare_digest(a_shared, b_shared):
        raise ProvisioningError("Provisioned Alice and Bob packages failed cross-copy verification")
    if a_man.epoch_id != b_man.epoch_id or a_man.slots != b_man.slots or a_man.profile != b_man.profile:
        raise ProvisioningError("Provisioned pair metadata mismatch")

    return ProvisionedPair(
        epoch_id=epoch_id,
        slots=slots,
        profile=profile,
        alice_path=alice_path,
        bob_path=bob_path,
        alice_manifest=a_man,
        bob_manifest=b_man,
    )
