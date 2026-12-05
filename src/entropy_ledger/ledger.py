"""Durable SQLite ledger, validating single-writer factory, and OS process lock.

Implements SPECIFICATION.md v0.3-draft Sections 7, 7.1, 7.2, 7.3 and decisions
D-08, D-22, D-23, D-24, D-26, D-27, D-28.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from entropy_ledger.framing import PACKET_SIZE, VALID_DIRECTIONS
from entropy_ledger.provisioning import (
    VALID_ROLES,
    VaultManifest,
    atomic_write_file,
    validate_package_file,
)

if os.name == "nt":
    import msvcrt
else:
    import fcntl


DEFAULT_MAX_ATTEMPTS_R = 8  # Provisional baseline (D-05)
DURABLE_PAIR_WAL = ("wal", 2)  # WAL + synchronous=FULL (2)
DURABLE_PAIR_ROLLBACK = ("delete", 3)  # DELETE + synchronous=EXTRA (3)


class LedgerError(RuntimeError):
    """Base error for durable ledger failures."""


class LedgerConfigError(LedgerError):
    """Raised on invalid durability pragmas, foreign_keys mismatch, or second writer."""


class ProcessLockError(LedgerError):
    """Raised when another process already holds the exclusive ledger lock."""


class InstallationMismatchError(LedgerError):
    """Raised when the ledger's install_id does not match the local installation."""


class LedgerCorruptionError(LedgerError):
    """Raised on failed PRAGMA integrity_check or cross-table invariant violations."""


class AuthorityError(LedgerError):
    """Raised when a one-shot construction or receive-check authority is misused."""


class EpochStateError(LedgerError):
    """Raised on invalid epoch transitions, collisions, or inactive epoch use."""


class UncertainCommitError(LedgerError):
    """Raised when a durable commit outcome is uncertain."""


class ProcessLock:
    """OS-level exclusive lock independent of SQLite connections (AM-39 / R14)."""

    def __init__(self, lock_path: Path) -> None:
        self._path = Path(lock_path)
        self._fd: int | None = None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        fd = os.open(str(self._path), flags, 0o600)
        try:
            # Ensure file has at least 1 byte for Windows msvcrt byte-range locking
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"L")
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise ProcessLockError(
                        f"Ledger is already locked by another live process: {self._path}"
                    ) from exc
            else:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise ProcessLockError(
                        f"Ledger is already locked by another live process: {self._path}"
                    ) from exc
            self._fd = fd
        except BaseException:
            os.close(fd)
            raise

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if os.name == "nt":
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)

    @property
    def held(self) -> bool:
        return self._fd is not None


class ConstructionAuthority:
    """In-memory one-shot capability granting permission to read slot secrets ONCE (D-22).

    Minted solely upon clean return of a durable burn COMMIT. Never persisted,
    logged, renewed, or minted from durable state.
    """

    def __init__(self, epoch_id: bytes, direction: int, slot_index: int, op_id: str) -> None:
        self._epoch_id = epoch_id
        self._direction = direction
        self._slot_index = slot_index
        self._op_id = op_id
        self._consumed = False
        self._lock = threading.Lock()

    @property
    def epoch_id(self) -> bytes:
        return self._epoch_id

    @property
    def direction(self) -> int:
        return self._direction

    @property
    def slot_index(self) -> int:
        return self._slot_index

    @property
    def op_id(self) -> str:
        return self._op_id

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(self) -> tuple[bytes, int, int, str]:
        """Atomically consume this one-shot authority before reading any secret byte."""
        with self._lock:
            if self._consumed:
                raise AuthorityError(
                    f"ConstructionAuthority already consumed for slot {self._slot_index}"
                )
            self._consumed = True
            return (self._epoch_id, self._direction, self._slot_index, self._op_id)

    def __getstate__(self) -> Any:
        raise TypeError("ConstructionAuthority cannot be pickled or persisted")


class ReceiveCheckAuthority:
    """In-memory one-shot capability granting permission for ONE MAC check (S5c / AM-41)."""

    def __init__(
        self, epoch_id: bytes, direction: int, slot_index: int, attempt_number: int
    ) -> None:
        self._epoch_id = epoch_id
        self._direction = direction
        self._slot_index = slot_index
        self._attempt_number = attempt_number
        self._consumed = False
        self._lock = threading.Lock()

    @property
    def epoch_id(self) -> bytes:
        return self._epoch_id

    @property
    def direction(self) -> int:
        return self._direction

    @property
    def slot_index(self) -> int:
        return self._slot_index

    @property
    def attempt_number(self) -> int:
        return self._attempt_number

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(self) -> tuple[bytes, int, int, int]:
        with self._lock:
            if self._consumed:
                raise AuthorityError(
                    f"ReceiveCheckAuthority already consumed for slot {self._slot_index}"
                )
            self._consumed = True
            return (self._epoch_id, self._direction, self._slot_index, self._attempt_number)

    def __getstate__(self) -> Any:
        raise TypeError("ReceiveCheckAuthority cannot be pickled or persisted")


@dataclass(slots=True)
class LedgerHooks:
    """Optional fault/crash instrumentation callbacks for Tier-1/Tier-2 testing."""

    on_before_burn_commit: Callable[[bytes, int, int], None] | None = None
    on_after_burn_commit: Callable[[bytes, int, int], None] | None = None
    on_before_seal_commit: Callable[[bytes, int, int], None] | None = None
    on_after_seal_commit: Callable[[bytes, int, int], None] | None = None
    on_before_rx_reserve_commit: Callable[[bytes, int, int], None] | None = None
    on_after_rx_reserve_commit: Callable[[bytes, int, int, int], None] | None = None
    on_before_rx_accept_commit: Callable[[bytes, int, int], None] | None = None
    on_after_rx_accept_commit: Callable[[bytes, int, int], None] | None = None
    on_after_retire_commit: Callable[[bytes], None] | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_or_create_install_id(install_id_path: Path, *, allow_create: bool = True) -> str:
    """Load local installation ID (stored outside ledger directory) or create & fsync it."""
    install_id_path = Path(install_id_path)
    if install_id_path.is_file():
        val = install_id_path.read_text(encoding="utf-8").strip()
        if len(val) == 32:
            return val
        raise InstallationMismatchError(f"Corrupt installation ID file: {install_id_path}")
    if not allow_create:
        raise InstallationMismatchError(f"Missing installation ID file: {install_id_path}")
    new_id = os.urandom(16).hex()
    atomic_write_file(install_id_path, (new_id + "\n").encode("utf-8"))
    return new_id


def open_validated_write_connection(
    db_path: Path,
    *,
    durable_mode: str = "wal",
    force_unsafe_synchronous: int | None = None,
    skip_readback: bool = False,
) -> sqlite3.Connection:
    """Single validating factory for the process's sole write-capable SQLite connection (D-23).

    Sets and reads back:
      1. Durable journal_mode + synchronous pair: ('wal', FULL=2) or ('delete', EXTRA=3).
      2. PRAGMA foreign_keys = ON (1).
    Uses isolation_level=None for 100% explicit BEGIN IMMEDIATE / COMMIT control.
    `force_unsafe_synchronous` and `skip_readback` exist solely for R12/R19/R21 negative controls.
    """
    if durable_mode not in ("wal", "rollback"):
        raise LedgerConfigError(f"Unsupported durable_mode: {durable_mode!r}")

    conn = sqlite3.connect(
        str(db_path),
        isolation_level=None,  # Explicit transaction control: zero implicit BEGIN
        check_same_thread=False,
        timeout=5.0,
    )
    conn.row_factory = sqlite3.Row
    try:
        if durable_mode == "wal":
            expected_jm, expected_sync = DURABLE_PAIR_WAL
            conn.execute("PRAGMA journal_mode = WAL")
            sync_val = force_unsafe_synchronous if force_unsafe_synchronous is not None else 2
            conn.execute(f"PRAGMA synchronous = {sync_val}")
        else:
            expected_jm, expected_sync = DURABLE_PAIR_ROLLBACK
            conn.execute("PRAGMA journal_mode = DELETE")
            sync_val = force_unsafe_synchronous if force_unsafe_synchronous is not None else 3
            conn.execute(f"PRAGMA synchronous = {sync_val}")

        conn.execute("PRAGMA foreign_keys = ON")

        if not skip_readback:
            actual_jm = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            actual_sync = int(conn.execute("PRAGMA synchronous").fetchone()[0])
            actual_fk = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])

            valid_pair = (actual_jm, actual_sync) in (DURABLE_PAIR_WAL, DURABLE_PAIR_ROLLBACK)
            if not valid_pair or actual_jm != expected_jm or actual_sync != expected_sync:
                raise LedgerConfigError(
                    f"SQLite durability pair mismatch: got ({actual_jm!r}, sync={actual_sync}), "
                    f"required ({expected_jm!r}, sync={expected_sync})"
                )
            if actual_fk != 1:
                raise LedgerConfigError(f"SQLite PRAGMA foreign_keys must be ON (1), got {actual_fk}")
        return conn
    except BaseException:
        conn.close()
        raise


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS endpoint_meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    local_role TEXT NOT NULL CHECK(local_role IN ('A', 'B')),
    install_id TEXT NOT NULL,
    default_send_epoch_id BLOB
);

CREATE TABLE IF NOT EXISTS epochs (
    epoch_id BLOB PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('A', 'B')),
    slots INTEGER NOT NULL CHECK(slots >= 1),
    profile TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('STAGED', 'ACTIVE', 'RETIRED')),
    binding_id TEXT NOT NULL,
    vault_path TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tx_cursors (
    epoch_id BLOB NOT NULL REFERENCES epochs(epoch_id),
    dir INTEGER NOT NULL CHECK(dir IN (0, 1)),
    next_slot INTEGER NOT NULL CHECK(next_slot >= 0),
    PRIMARY KEY (epoch_id, dir)
);

CREATE TABLE IF NOT EXISTS tx_slots (
    epoch_id BLOB NOT NULL REFERENCES epochs(epoch_id),
    dir INTEGER NOT NULL CHECK(dir IN (0, 1)),
    slot_index INTEGER NOT NULL CHECK(slot_index >= 0),
    state TEXT NOT NULL CHECK(state IN ('BURNED', 'SEALED')),
    owner_token TEXT,
    op_id TEXT,
    PRIMARY KEY (epoch_id, dir, slot_index)
);

CREATE TABLE IF NOT EXISTS outbox (
    epoch_id BLOB NOT NULL,
    dir INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    wire_bytes BLOB NOT NULL CHECK(length(wire_bytes) = 1072),
    local_status TEXT NOT NULL CHECK(local_status IN ('QUEUED', 'SUBMITTED')),
    PRIMARY KEY (epoch_id, dir, slot_index),
    FOREIGN KEY (epoch_id, dir, slot_index) REFERENCES tx_slots(epoch_id, dir, slot_index)
);

CREATE TABLE IF NOT EXISTS rx_slots (
    epoch_id BLOB NOT NULL REFERENCES epochs(epoch_id),
    dir INTEGER NOT NULL CHECK(dir IN (0, 1)),
    slot_index INTEGER NOT NULL CHECK(slot_index >= 0),
    attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
    state TEXT NOT NULL CHECK(state IN ('OPEN', 'ACCEPTED', 'REJECTED_AUTHENTICATED_FORMAT', 'LOCKED')),
    PRIMARY KEY (epoch_id, dir, slot_index)
);

CREATE TABLE IF NOT EXISTS inbox (
    epoch_id BLOB NOT NULL,
    dir INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    plaintext TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (epoch_id, dir, slot_index),
    FOREIGN KEY (epoch_id, dir, slot_index) REFERENCES rx_slots(epoch_id, dir, slot_index)
);

CREATE TABLE IF NOT EXISTS audit (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    epoch_id BLOB,
    dir INTEGER,
    slot_index INTEGER,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class Ledger:
    """Crash-safe durable state machine backed by a single validated SQLite writer."""

    def __init__(
        self,
        ledger_dir: Path,
        *,
        local_role: str | None = None,
        install_id_path: Path | None = None,
        max_attempts_r: int = DEFAULT_MAX_ATTEMPTS_R,
        durable_mode: str = "wal",
        hooks: LedgerHooks | None = None,
        force_unsafe_synchronous: int | None = None,
        skip_readback: bool = False,
        bypass_vault_revalidation: bool = False,
    ) -> None:
        if max_attempts_r < 1:
            raise ValueError("max_attempts_r must be >= 1")
        self._dir = Path(ledger_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._dir / "ledger.db"
        self._lock_path = self._dir / "ledger.lock"
        self._vaults_dir = self._dir / "vaults"
        self._vaults_dir.mkdir(parents=True, exist_ok=True)

        self._install_id_path = (
            Path(install_id_path)
            if install_id_path is not None
            else self._dir.parent / ".entropy_ledger_install_id"
        )
        self._max_attempts_r = max_attempts_r
        self._durable_mode = durable_mode
        self._hooks = hooks or LedgerHooks()
        self._force_unsafe_synchronous = force_unsafe_synchronous
        self._skip_readback = skip_readback
        self._process_token = os.urandom(16).hex()
        self._db_lock = threading.RLock()
        self._writer_active = False

        # Acquire OS-level exclusive process lock FIRST (independent of SQLite conn)
        self._process_lock = ProcessLock(self._lock_path)
        self._process_lock.acquire()

        self._conn: sqlite3.Connection | None = None
        try:
            db_existed = self._db_path.is_file() and self._db_path.stat().st_size > 0
            self._install_id = load_or_create_install_id(
                self._install_id_path, allow_create=not db_existed
            )
            self._open_sole_writer()
            self._initialize_or_verify(
                local_role=local_role,
                db_existed=db_existed,
                bypass_vault_revalidation=bypass_vault_revalidation,
            )
        except BaseException:
            self.close()
            raise

    @property
    def ledger_dir(self) -> Path:
        return self._dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def vaults_dir(self) -> Path:
        return self._vaults_dir

    @property
    def process_token(self) -> str:
        return self._process_token

    @property
    def max_attempts_r(self) -> int:
        return self._max_attempts_r

    @property
    def local_role(self) -> str:
        return self._local_role

    @property
    def process_lock_held(self) -> bool:
        return self._process_lock.held

    def _open_sole_writer(self) -> None:
        if self._writer_active:
            raise LedgerConfigError(
                "Only one write-capable SQLite connection is permitted per process (D-23)"
            )
        self._conn = open_validated_write_connection(
            self._db_path,
            durable_mode=self._durable_mode,
            force_unsafe_synchronous=self._force_unsafe_synchronous,
            skip_readback=self._skip_readback,
        )
        self._writer_active = True

    def request_write_connection(self) -> sqlite3.Connection:
        """API guard enforcing D-23 / R21: refuses a second write-capable connection."""
        raise LedgerConfigError(
            "Second write-capable SQLite connection refused by factory policy (D-23 / R21)"
        )

    def open_readonly_connection(self) -> sqlite3.Connection:
        """Open a read-only SQLite connection (D-23)."""
        uri = f"file:{self._db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn

    def reset_connection(self) -> None:
        """Close and reopen the sole SQLite writer WITHOUT releasing the OS process lock."""
        with self._db_lock:
            if self._conn is not None:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                try:
                    self._conn.close()
                finally:
                    self._conn = None
                    self._writer_active = False
            self._open_sole_writer()
            assert self._process_lock.held

    def close(self) -> None:
        with self._db_lock:
            if self._conn is not None:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                try:
                    self._conn.close()
                finally:
                    self._conn = None
                    self._writer_active = False
            self._process_lock.release()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise LedgerError("Ledger is closed")
        return self._conn

    def _safe_rollback_or_reset(self) -> None:
        """Guarantee no zombie open transaction after any SQLite error (AM-39)."""
        if self._conn is None:
            return
        try:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            self.reset_connection()

    def _initialize_or_verify(
        self,
        *,
        local_role: str | None,
        db_existed: bool,
        bypass_vault_revalidation: bool,
    ) -> None:
        conn = self._require_conn()

        # Startup PRAGMA integrity_check (R10 / AM-39)
        try:
            ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.DatabaseError as exc:
            raise LedgerCorruptionError(f"SQLite integrity_check failed: {exc}") from exc
        if len(ic_rows) != 1 or str(ic_rows[0][0]).lower() != "ok":
            raise LedgerCorruptionError(f"SQLite integrity_check reported corruption: {ic_rows!r}")

        if not db_existed:
            if local_role not in VALID_ROLES:
                raise LedgerError(
                    f"Initial ledger creation requires explicit local_role ('A' or 'B'), got {local_role!r} (D-26)"
                )
            conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _SCHEMA_SQL.strip().split(";"):
                    s = stmt.strip()
                    if s:
                        conn.execute(s)
                conn.execute(
                    "INSERT INTO endpoint_meta(id, local_role, install_id, default_send_epoch_id) "
                    "VALUES (1, ?, ?, NULL)",
                    (local_role, self._install_id),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise
            self._local_role = local_role
            return

        # Existing DB: verify schema, install_id, local_role, and cross-table invariants
        try:
            meta = conn.execute(
                "SELECT local_role, install_id, default_send_epoch_id FROM endpoint_meta WHERE id = 1"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise LedgerCorruptionError(f"Missing or corrupt endpoint_meta table: {exc}") from exc
        if meta is None:
            raise LedgerCorruptionError("endpoint_meta row missing")
        if meta["install_id"] != self._install_id:
            raise InstallationMismatchError(
                "Ledger install_id does not match this installation (possible moved ledger; R14)"
            )
        if local_role is not None and meta["local_role"] != local_role:
            raise LedgerError(
                f"Endpoint local_role mismatch: ledger is {meta['local_role']!r}, requested {local_role!r}"
            )
        self._local_role = str(meta["local_role"])

        self._verify_cross_table_invariants(bypass_vault_revalidation=bypass_vault_revalidation)
        self._apply_recovery_lock_rule()

    def _verify_cross_table_invariants(self, *, bypass_vault_revalidation: bool = False) -> None:
        conn = self._require_conn()

        # 1. Every SEALED tx_slot must have an outbox row, and no BURNED slot may have an outbox row
        orphan_sealed = conn.execute(
            """
            SELECT t.epoch_id, t.dir, t.slot_index
            FROM tx_slots t
            LEFT JOIN outbox o
              ON t.epoch_id = o.epoch_id AND t.dir = o.dir AND t.slot_index = o.slot_index
            WHERE t.state = 'SEALED' AND o.epoch_id IS NULL
            """
        ).fetchall()
        if orphan_sealed:
            raise LedgerCorruptionError(
                f"Cross-table invariant violation: {len(orphan_sealed)} SEALED slot(s) missing outbox row"
            )

        burned_with_outbox = conn.execute(
            """
            SELECT t.epoch_id, t.dir, t.slot_index
            FROM tx_slots t
            JOIN outbox o
              ON t.epoch_id = o.epoch_id AND t.dir = o.dir AND t.slot_index = o.slot_index
            WHERE t.state = 'BURNED'
            """
        ).fetchall()
        if burned_with_outbox:
            raise LedgerCorruptionError(
                f"Cross-table invariant violation: {len(burned_with_outbox)} BURNED slot(s) have outbox row"
            )

        # 2. Every ACCEPTED rx_slot must have an inbox row, and no non-ACCEPTED slot may have an inbox row
        orphan_accepted = conn.execute(
            """
            SELECT r.epoch_id, r.dir, r.slot_index
            FROM rx_slots r
            LEFT JOIN inbox i
              ON r.epoch_id = i.epoch_id AND r.dir = i.dir AND r.slot_index = i.slot_index
            WHERE r.state = 'ACCEPTED' AND i.epoch_id IS NULL
            """
        ).fetchall()
        if orphan_accepted:
            raise LedgerCorruptionError(
                f"Cross-table invariant violation: {len(orphan_accepted)} ACCEPTED slot(s) missing inbox row"
            )

        non_accepted_inbox = conn.execute(
            """
            SELECT r.epoch_id, r.dir, r.slot_index
            FROM rx_slots r
            JOIN inbox i
              ON r.epoch_id = i.epoch_id AND r.dir = i.dir AND r.slot_index = i.slot_index
            WHERE r.state != 'ACCEPTED'
            """
        ).fetchall()
        if non_accepted_inbox:
            raise LedgerCorruptionError(
                f"Cross-table invariant violation: {len(non_accepted_inbox)} non-ACCEPTED slot(s) have inbox row"
            )

        # 3. Every ACTIVE epoch must match local_role and re-validate binding to its local vault package
        active_epochs = conn.execute(
            "SELECT epoch_id, role, slots, profile, binding_id, vault_path FROM epochs WHERE status = 'ACTIVE'"
        ).fetchall()
        for row in active_epochs:
            if row["role"] != self._local_role:
                raise LedgerCorruptionError("ACTIVE epoch role does not match endpoint local_role")
            if not bypass_vault_revalidation:
                vpath = Path(row["vault_path"])
                try:
                    manifest, _ = validate_package_file(vpath, expected_role=self._local_role)
                except Exception as exc:
                    raise LedgerCorruptionError(
                        f"ACTIVE epoch {row['epoch_id'].hex()[:12]} failed vault re-validation at recovery: {exc}"
                    ) from exc
                if (
                    manifest.epoch_id != row["epoch_id"]
                    or manifest.slots != row["slots"]
                    or manifest.profile != row["profile"]
                    or manifest.package_binding_id != row["binding_id"]
                ):
                    raise LedgerCorruptionError(
                        f"ACTIVE epoch {row['epoch_id'].hex()[:12]} binding mismatch at recovery"
                    )

    def _apply_recovery_lock_rule(self) -> None:
        """Recovery-only lock rule (SPECIFICATION.md 7.2 step 5):
        With no live operation owning any slot, OPEN slots with attempt_count >= R
        in ACTIVE epochs transition to LOCKED.
        """
        conn = self._require_conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute(
                """
                SELECT r.epoch_id, r.dir, r.slot_index, r.attempt_count
                FROM rx_slots r
                JOIN epochs e ON r.epoch_id = e.epoch_id
                WHERE e.status = 'ACTIVE' AND r.state = 'OPEN' AND r.attempt_count >= ?
                """,
                (self._max_attempts_r,),
            ).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE rx_slots SET state = 'LOCKED' "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (row["epoch_id"], row["dir"], row["slot_index"]),
                )
                conn.execute(
                    "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                    "VALUES ('SLOT_LOCKED_RECOVERY', ?, ?, ?, ?, ?)",
                    (
                        row["epoch_id"],
                        row["dir"],
                        row["slot_index"],
                        f"attempts={row['attempt_count']}",
                        _utc_now(),
                    ),
                )
            conn.execute("COMMIT")
        except BaseException:
            self._safe_rollback_or_reset()
            raise

    # ------------------------------------------------------------------
    # Epoch lifecycle transactions
    # ------------------------------------------------------------------

    def activate_epoch(
        self,
        manifest: VaultManifest,
        staged_vault_path: Path,
        *,
        set_as_default_send: bool = False,
    ) -> None:
        """Atomically activate a validated staged epoch (at most once per epoch_id)."""
        if manifest.role != self._local_role:
            raise EpochStateError(
                f"Role mismatch: package {manifest.role!r} != endpoint {self._local_role!r}"
            )
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (manifest.epoch_id,)
                ).fetchone()
                if existing is not None:
                    status = existing["status"]
                    if status in ("ACTIVE", "RETIRED"):
                        raise EpochStateError(
                            f"Epoch {manifest.epoch_id.hex()[:12]} already exists with status {status}; re-import refused (D-17)"
                        )
                    # Replace STAGED row if present
                    conn.execute(
                        "UPDATE epochs SET role=?, slots=?, profile=?, status='ACTIVE', binding_id=?, vault_path=? "
                        "WHERE epoch_id=?",
                        (
                            manifest.role,
                            manifest.slots,
                            manifest.profile,
                            manifest.package_binding_id,
                            str(staged_vault_path),
                            manifest.epoch_id,
                        ),
                    )
                else:
                    conn.execute(
                        "INSERT INTO epochs(epoch_id, role, slots, profile, status, binding_id, vault_path) "
                        "VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?)",
                        (
                            manifest.epoch_id,
                            manifest.role,
                            manifest.slots,
                            manifest.profile,
                            manifest.package_binding_id,
                            str(staged_vault_path),
                        ),
                    )
                conn.execute(
                    "INSERT OR IGNORE INTO tx_cursors(epoch_id, dir, next_slot) VALUES (?, ?, 0)",
                    (manifest.epoch_id, manifest.send_direction),
                )
                cur_default = conn.execute(
                    "SELECT default_send_epoch_id FROM endpoint_meta WHERE id = 1"
                ).fetchone()["default_send_epoch_id"]
                if set_as_default_send or cur_default is None:
                    conn.execute(
                        "UPDATE endpoint_meta SET default_send_epoch_id = ? WHERE id = 1",
                        (manifest.epoch_id,),
                    )
                conn.execute(
                    "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                    "VALUES ('EPOCH_ACTIVATED', ?, NULL, NULL, ?, ?)",
                    (
                        manifest.epoch_id,
                        f"role={manifest.role},slots={manifest.slots},profile={manifest.profile}",
                        _utc_now(),
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

    def set_default_send_epoch(self, epoch_id: bytes) -> None:
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if row is None or row["status"] != "ACTIVE":
                    raise EpochStateError("Designated send epoch must be locally ACTIVE")
                conn.execute(
                    "UPDATE endpoint_meta SET default_send_epoch_id = ? WHERE id = 1",
                    (epoch_id,),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

    def retire_epoch(self, epoch_id: bytes) -> None:
        """Irreversibly retire an epoch in one durable transaction (D-24)."""
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if row is None:
                    raise EpochStateError("Cannot retire unknown epoch")
                if row["status"] == "RETIRED":
                    conn.execute("ROLLBACK")
                    return
                if row["status"] != "ACTIVE":
                    raise EpochStateError(f"Cannot retire epoch in status {row['status']}")
                conn.execute(
                    "UPDATE epochs SET status = 'RETIRED' WHERE epoch_id = ?", (epoch_id,)
                )
                conn.execute(
                    "UPDATE endpoint_meta SET default_send_epoch_id = NULL "
                    "WHERE id = 1 AND default_send_epoch_id = ?",
                    (epoch_id,),
                )
                conn.execute(
                    "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                    "VALUES ('EPOCH_RETIRED', ?, NULL, NULL, 'irreversible tombstone', ?)",
                    (epoch_id, _utc_now()),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise
            if self._hooks.on_after_retire_commit is not None:
                self._hooks.on_after_retire_commit(epoch_id)

    # ------------------------------------------------------------------
    # Sender transactions (Section 7.1, D-22, D-27)
    # ------------------------------------------------------------------

    def burn_next_slot(self, epoch_id: bytes | None = None) -> ConstructionAuthority:
        """Transaction 1: allocate next unused slot per (epoch_id, send_dir), mark BURNED,
        commit, and ONLY on clean commit return mint one-shot ConstructionAuthority."""
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if epoch_id is None:
                    meta = conn.execute(
                        "SELECT default_send_epoch_id FROM endpoint_meta WHERE id = 1"
                    ).fetchone()
                    epoch_id = meta["default_send_epoch_id"]
                    if epoch_id is None:
                        raise EpochStateError("No default active send epoch configured")

                ep = conn.execute(
                    "SELECT role, slots, status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    raise EpochStateError("Target send epoch is not ACTIVE")

                send_dir = 0 if ep["role"] == "A" else 1
                cur_row = conn.execute(
                    "SELECT next_slot FROM tx_cursors WHERE epoch_id = ? AND dir = ?",
                    (epoch_id, send_dir),
                ).fetchone()
                if cur_row is None:
                    raise LedgerCorruptionError("Missing tx_cursors row for ACTIVE epoch")
                slot_idx = int(cur_row["next_slot"])
                if slot_idx >= int(ep["slots"]):
                    raise EpochStateError(
                        f"Send reserve exhausted for epoch {epoch_id.hex()[:12]} ({slot_idx}/{ep['slots']})"
                    )

                op_id = os.urandom(16).hex()
                conn.execute(
                    "UPDATE tx_cursors SET next_slot = ? WHERE epoch_id = ? AND dir = ?",
                    (slot_idx + 1, epoch_id, send_dir),
                )
                conn.execute(
                    "INSERT INTO tx_slots(epoch_id, dir, slot_index, state, owner_token, op_id) "
                    "VALUES (?, ?, ?, 'BURNED', ?, ?)",
                    (epoch_id, send_dir, slot_idx, self._process_token, op_id),
                )
                if self._hooks.on_before_burn_commit is not None:
                    self._hooks.on_before_burn_commit(epoch_id, send_dir, slot_idx)
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._safe_rollback_or_reset()
                raise UncertainCommitError(f"Burn commit error (inspect durable state): {exc}") from exc
            except BaseException:
                self._safe_rollback_or_reset()
                raise

            if self._hooks.on_after_burn_commit is not None:
                self._hooks.on_after_burn_commit(epoch_id, send_dir, slot_idx)
            return ConstructionAuthority(
                epoch_id=epoch_id,
                direction=send_dir,
                slot_index=slot_idx,
                op_id=op_id,
            )

    def seal_slot(
        self,
        epoch_id: bytes,
        direction: int,
        slot_index: int,
        op_id: str,
        wire_bytes: bytes,
    ) -> None:
        """Transaction 2: check BURNED + process_token + op_id + epoch ACTIVE, insert outbox, set SEALED."""
        if len(wire_bytes) != PACKET_SIZE:
            raise ValueError(f"wire_bytes must be {PACKET_SIZE} bytes")
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ep = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    raise EpochStateError("Cannot seal slot: epoch is not ACTIVE")

                row = conn.execute(
                    "SELECT state, owner_token, op_id FROM tx_slots "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                ).fetchone()
                if row is None:
                    raise LedgerError("Cannot seal unburned slot")
                if (
                    row["state"] != "BURNED"
                    or row["owner_token"] != self._process_token
                    or row["op_id"] != op_id
                ):
                    raise AuthorityError(
                        "Seal precondition failed (state, process_token, or op_id mismatch)"
                    )

                conn.execute(
                    "INSERT INTO outbox(epoch_id, dir, slot_index, wire_bytes, local_status) "
                    "VALUES (?, ?, ?, ?, 'QUEUED')",
                    (epoch_id, direction, slot_index, wire_bytes),
                )
                conn.execute(
                    "UPDATE tx_slots SET state = 'SEALED', owner_token = NULL "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                )
                if self._hooks.on_before_seal_commit is not None:
                    self._hooks.on_before_seal_commit(epoch_id, direction, slot_index)
                conn.execute("COMMIT")
            except sqlite3.OperationalError as exc:
                # Definitely-failed or uncertain SQLite commit -> clean up connection!
                self._safe_rollback_or_reset()
                if "full" in str(exc).lower() or "disk" in str(exc).lower():
                    raise LedgerError(f"Seal failed (storage error): {exc}") from exc
                raise UncertainCommitError(f"Uncertain seal commit outcome: {exc}") from exc
            except sqlite3.Error as exc:
                self._safe_rollback_or_reset()
                raise UncertainCommitError(f"Uncertain seal commit outcome: {exc}") from exc
            except BaseException:
                self._safe_rollback_or_reset()
                raise

            if self._hooks.on_after_seal_commit is not None:
                self._hooks.on_after_seal_commit(epoch_id, direction, slot_index)

    def mark_outbox_submitted(self, epoch_id: bytes, direction: int, slot_index: int) -> None:
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "UPDATE outbox SET local_status = 'SUBMITTED' "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

    # ------------------------------------------------------------------
    # Receiver transactions (Section 7.2, AM-40, AM-41, D-28)
    # ------------------------------------------------------------------

    def check_rx_eligibility_readonly(
        self, epoch_id: bytes, direction: int, slot_index: int
    ) -> tuple[bool, str]:
        """Pre-check eligibility with ZERO durable writes (including no audit writes, R23)."""
        with self._db_lock:
            conn = self._require_conn()
            ep = conn.execute(
                "SELECT role, slots, status FROM epochs WHERE epoch_id = ?", (epoch_id,)
            ).fetchone()
            if ep is None:
                return False, "UNKNOWN_EPOCH"
            if ep["status"] != "ACTIVE":
                return False, f"EPOCH_{ep['status']}"
            expected_rx_dir = 1 if ep["role"] == "A" else 0
            if direction != expected_rx_dir:
                return False, "WRONG_DIRECTION"
            if not (0 <= slot_index < int(ep["slots"])):
                return False, "SLOT_OUT_OF_RANGE"

            r = conn.execute(
                "SELECT state, attempt_count FROM rx_slots "
                "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                (epoch_id, direction, slot_index),
            ).fetchone()
            if r is not None and r["state"] != "OPEN":
                return False, f"TERMINAL_{r['state']}"
            return True, "ELIGIBLE"

    def reserve_rx_attempt(
        self, epoch_id: bytes, direction: int, slot_index: int
    ) -> tuple[ReceiveCheckAuthority | None, str, int]:
        """Reserve one verification attempt durably before MAC check.

        Returns (authority_or_None, status, attempt_count).
        Terminal slots return (None, 'TERMINAL_<STATE>', count) with ZERO durable writes.
        Exhausted OPEN slots (count == R) transition to LOCKED and return (None, 'LOCKED', R).
        """
        with self._db_lock:
            conn = self._require_conn()
            # Fast zero-write pre-check so terminal/non-ACTIVE/out-of-range packets do zero writes (R23)
            eligible, reason = self.check_rx_eligibility_readonly(epoch_id, direction, slot_index)
            if not eligible:
                return None, reason, 0

            conn.execute("BEGIN IMMEDIATE")
            try:
                ep = conn.execute(
                    "SELECT role, slots, status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    conn.execute("ROLLBACK")
                    return None, "EPOCH_INACTIVE", 0
                expected_rx_dir = 1 if ep["role"] == "A" else 0
                if direction != expected_rx_dir or not (0 <= slot_index < int(ep["slots"])):
                    conn.execute("ROLLBACK")
                    return None, "INELIGIBLE", 0

                row = conn.execute(
                    "SELECT attempt_count, state FROM rx_slots "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                ).fetchone()

                if row is not None:
                    state = str(row["state"])
                    count = int(row["attempt_count"])
                    if state != "OPEN":
                        conn.execute("ROLLBACK")
                        return None, f"TERMINAL_{state}", count
                    if count >= self._max_attempts_r:
                        conn.execute(
                            "UPDATE rx_slots SET state = 'LOCKED' "
                            "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                            (epoch_id, direction, slot_index),
                        )
                        conn.execute(
                            "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                            "VALUES ('SLOT_LOCKED', ?, ?, ?, ?, ?)",
                            (epoch_id, direction, slot_index, f"attempts={count}", _utc_now()),
                        )
                        conn.execute("COMMIT")
                        return None, "LOCKED", count
                    new_count = count + 1
                    conn.execute(
                        "UPDATE rx_slots SET attempt_count = ? "
                        "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                        (new_count, epoch_id, direction, slot_index),
                    )
                else:
                    new_count = 1
                    conn.execute(
                        "INSERT INTO rx_slots(epoch_id, dir, slot_index, attempt_count, state) "
                        "VALUES (?, ?, ?, 1, 'OPEN')",
                        (epoch_id, direction, slot_index),
                    )

                if self._hooks.on_before_rx_reserve_commit is not None:
                    self._hooks.on_before_rx_reserve_commit(epoch_id, direction, slot_index)
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

            if self._hooks.on_after_rx_reserve_commit is not None:
                self._hooks.on_after_rx_reserve_commit(epoch_id, direction, slot_index, new_count)
            auth = ReceiveCheckAuthority(
                epoch_id=epoch_id,
                direction=direction,
                slot_index=slot_index,
                attempt_number=new_count,
            )
            return auth, "RESERVED", new_count

    def record_rx_bad_tag(
        self, epoch_id: bytes, direction: int, slot_index: int, attempt_count: int
    ) -> str:
        """Record bad-tag outcome: LOCKED if attempt_count >= R, else keep OPEN."""
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ep = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    conn.execute("ROLLBACK")
                    return "EPOCH_INACTIVE"

                if attempt_count >= self._max_attempts_r:
                    conn.execute(
                        "UPDATE rx_slots SET state = 'LOCKED' "
                        "WHERE epoch_id = ? AND dir = ? AND slot_index = ? AND state = 'OPEN'",
                        (epoch_id, direction, slot_index),
                    )
                    conn.execute(
                        "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                        "VALUES ('SLOT_LOCKED', ?, ?, ?, ?, ?)",
                        (epoch_id, direction, slot_index, f"attempts={attempt_count}", _utc_now()),
                    )
                    conn.execute("COMMIT")
                    return "LOCKED"
                else:
                    conn.execute(
                        "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                        "VALUES ('BAD_TAG', ?, ?, ?, ?, ?)",
                        (epoch_id, direction, slot_index, f"attempts={attempt_count}", _utc_now()),
                    )
                    conn.execute("COMMIT")
                    return "OPEN"
            except BaseException:
                self._safe_rollback_or_reset()
                raise

    def commit_rx_accept(
        self, epoch_id: bytes, direction: int, slot_index: int, plaintext: str
    ) -> None:
        """Atomically insert unique inbox record and mark slot ACCEPTED."""
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ep = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    raise EpochStateError("Cannot accept packet: epoch is not ACTIVE")

                row = conn.execute(
                    "SELECT state FROM rx_slots WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                ).fetchone()
                if row is None or row["state"] != "OPEN":
                    raise LedgerError("Cannot accept on non-OPEN receive slot")

                conn.execute(
                    "INSERT INTO inbox(epoch_id, dir, slot_index, plaintext, received_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (epoch_id, direction, slot_index, plaintext, _utc_now()),
                )
                conn.execute(
                    "UPDATE rx_slots SET state = 'ACCEPTED' "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                    (epoch_id, direction, slot_index),
                )
                if self._hooks.on_before_rx_accept_commit is not None:
                    self._hooks.on_before_rx_accept_commit(epoch_id, direction, slot_index)
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

            if self._hooks.on_after_rx_accept_commit is not None:
                self._hooks.on_after_rx_accept_commit(epoch_id, direction, slot_index)

    def commit_rx_authenticated_format_reject(
        self, epoch_id: bytes, direction: int, slot_index: int, reason: str
    ) -> None:
        """Mark slot terminal REJECTED_AUTHENTICATED_FORMAT with NO inbox row and critical audit alert."""
        with self._db_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ep = conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id = ?", (epoch_id,)
                ).fetchone()
                if ep is None or ep["status"] != "ACTIVE":
                    raise EpochStateError("Epoch is not ACTIVE")

                conn.execute(
                    "UPDATE rx_slots SET state = 'REJECTED_AUTHENTICATED_FORMAT' "
                    "WHERE epoch_id = ? AND dir = ? AND slot_index = ? AND state = 'OPEN'",
                    (epoch_id, direction, slot_index),
                )
                conn.execute(
                    "INSERT INTO audit(event_type, epoch_id, dir, slot_index, detail, created_at) "
                    "VALUES ('CRITICAL_REJECTED_AUTHENTICATED_FORMAT', ?, ?, ?, ?, ?)",
                    (
                        epoch_id,
                        direction,
                        slot_index,
                        f"CRITICAL ANOMALY (possible forgery F, pad corruption, or peer fault): {reason}",
                        _utc_now(),
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                self._safe_rollback_or_reset()
                raise

    # ------------------------------------------------------------------
    # Read-only query helpers (for Endpoint facade & UI)
    # ------------------------------------------------------------------

    def get_default_send_epoch_id(self) -> bytes | None:
        with self._db_lock:
            row = self._require_conn().execute(
                "SELECT default_send_epoch_id FROM endpoint_meta WHERE id = 1"
            ).fetchone()
            return row["default_send_epoch_id"] if row else None

    def list_epochs(self) -> list[dict[str, Any]]:
        with self._db_lock:
            conn = self._require_conn()
            rows = conn.execute(
                "SELECT epoch_id, role, slots, profile, status, binding_id, vault_path "
                "FROM epochs ORDER BY rowid ASC"
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                eid = r["epoch_id"]
                send_dir = 0 if r["role"] == "A" else 1
                recv_dir = 1 - send_dir
                cur = conn.execute(
                    "SELECT next_slot FROM tx_cursors WHERE epoch_id = ? AND dir = ?",
                    (eid, send_dir),
                ).fetchone()
                next_slot = int(cur["next_slot"]) if cur else 0
                tx_counts = {
                    x["state"]: int(x["c"])
                    for x in conn.execute(
                        "SELECT state, COUNT(*) AS c FROM tx_slots WHERE epoch_id = ? GROUP BY state",
                        (eid,),
                    ).fetchall()
                }
                rx_counts = {
                    x["state"]: int(x["c"])
                    for x in conn.execute(
                        "SELECT state, COUNT(*) AS c FROM rx_slots WHERE epoch_id = ? GROUP BY state",
                        (eid,),
                    ).fetchall()
                }
                out.append(
                    {
                        "epoch_id_hex": eid.hex(),
                        "epoch_id": eid,
                        "role": r["role"],
                        "slots": int(r["slots"]),
                        "profile": r["profile"],
                        "status": r["status"],
                        "binding_id": r["binding_id"],
                        "vault_path": r["vault_path"],
                        "send_dir": send_dir,
                        "recv_dir": recv_dir,
                        "send_used": next_slot,
                        "send_remaining": max(0, int(r["slots"]) - next_slot),
                        "tx_burned_abandoned": tx_counts.get("BURNED", 0),
                        "tx_sealed": tx_counts.get("SEALED", 0),
                        "rx_accepted": rx_counts.get("ACCEPTED", 0),
                        "rx_locked": rx_counts.get("LOCKED", 0),
                        "rx_rejected_auth_format": rx_counts.get("REJECTED_AUTHENTICATED_FORMAT", 0),
                    }
                )
            return out

    def list_outbox(self, epoch_id: bytes | None = None, *, active_only: bool = False) -> list[dict[str, Any]]:
        with self._db_lock:
            conn = self._require_conn()
            sql = """
                SELECT o.epoch_id, o.dir, o.slot_index, o.wire_bytes, o.local_status, e.status AS epoch_status
                FROM outbox o
                JOIN epochs e ON o.epoch_id = e.epoch_id
            """
            conds: list[str] = []
            params: list[Any] = []
            if epoch_id is not None:
                conds.append("o.epoch_id = ?")
                params.append(epoch_id)
            if active_only:
                conds.append("e.status = 'ACTIVE'")
            if conds:
                sql += " WHERE " + " AND ".join(conds)
            sql += " ORDER BY o.epoch_id ASC, o.dir ASC, o.slot_index ASC"
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def list_inbox(self, epoch_id: bytes | None = None) -> list[dict[str, Any]]:
        """Inbox read contract: per (epoch_id, direction) in slot_index order."""
        with self._db_lock:
            conn = self._require_conn()
            if epoch_id is not None:
                rows = conn.execute(
                    "SELECT epoch_id, dir, slot_index, plaintext, received_at "
                    "FROM inbox WHERE epoch_id = ? ORDER BY dir ASC, slot_index ASC",
                    (epoch_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT epoch_id, dir, slot_index, plaintext, received_at "
                    "FROM inbox ORDER BY epoch_id ASC, dir ASC, slot_index ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    def list_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._db_lock:
            rows = self._require_conn().execute(
                "SELECT event_id, event_type, epoch_id, dir, slot_index, detail, created_at "
                "FROM audit ORDER BY event_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_audit_rows(self) -> int:
        with self._db_lock:
            return int(self._require_conn().execute("SELECT COUNT(*) FROM audit").fetchone()[0])

    def get_tx_slot(self, epoch_id: bytes, direction: int, slot_index: int) -> dict[str, Any] | None:
        with self._db_lock:
            r = self._require_conn().execute(
                "SELECT epoch_id, dir, slot_index, state, owner_token, op_id "
                "FROM tx_slots WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                (epoch_id, direction, slot_index),
            ).fetchone()
            return dict(r) if r else None

    def get_rx_slot(self, epoch_id: bytes, direction: int, slot_index: int) -> dict[str, Any] | None:
        with self._db_lock:
            r = self._require_conn().execute(
                "SELECT epoch_id, dir, slot_index, attempt_count, state "
                "FROM rx_slots WHERE epoch_id = ? AND dir = ? AND slot_index = ?",
                (epoch_id, direction, slot_index),
            ).fetchone()
            return dict(r) if r else None
