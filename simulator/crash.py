"""Deterministic Tier-2 fault-injecting storage layer (SPECIFICATION.md 7.3, AM-21, AM-38).

Models volatile OS/drive write cache separately from stable flushed storage:
- `live_dir` holds active files (both flushed and unflushed writes).
- `stable_dir` holds ONLY bytes explicitly flushed via durable SQLite commits
  (WAL+FULL or DELETE+EXTRA) or explicit vault file+directory fsync.
- `simulate_power_loss()` discards all unsynced volatile writes in `live_dir`
  and restores `live_dir` strictly from `stable_dir`.

This deterministically tests software use of flushes at all five Tier-2 boundaries
(R11/R12, R16, R17, R18, R19, R21, P03). Whole-VM hard-stop tests remain separate
external integration evidence for a named hypervisor/disk stack.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from entropy_ledger.ledger import DURABLE_PAIR_ROLLBACK, DURABLE_PAIR_WAL


class FaultInjectingStorageLayer:
    """Deterministic volatile-vs-stable storage mirror for Tier-2 power-loss testing."""

    def __init__(self, root_dir: Path) -> None:
        self._root = Path(root_dir)
        self._live_dir = self._root / "live"
        self._stable_dir = self._root / "stable"
        self._live_dir.mkdir(parents=True, exist_ok=True)
        self._stable_dir.mkdir(parents=True, exist_ok=True)
        self.flush_count = 0
        self.dropped_unsynced_count = 0

    @property
    def live_dir(self) -> Path:
        return self._live_dir

    @property
    def stable_dir(self) -> Path:
        return self._stable_dir

    def flush_all_to_stable(self) -> None:
        """Persist current live directory tree to stable storage (modeling completed fsync)."""
        if self._stable_dir.exists():
            shutil.rmtree(self._stable_dir)
        shutil.copytree(self._live_dir, self._stable_dir, ignore=shutil.ignore_patterns("*.lock"))
        self.flush_count += 1

    def flush_sqlite_if_durable(self, conn: sqlite3.Connection, ledger_subdir: str) -> bool:
        """Flush SQLite ledger files to stable storage ONLY if conn uses a durable pair.

        In WAL+FULL(2) or DELETE+EXTRA(3), SQLite calls fsync on every commit -> flushed.
        In synchronous=OFF(0) (negative controls R12, R19, R21), SQLite omits fsync -> NOT flushed!
        """
        jm = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        sync = int(conn.execute("PRAGMA synchronous").fetchone()[0])
        is_durable = (jm, sync) in (DURABLE_PAIR_WAL, DURABLE_PAIR_ROLLBACK)
        if not is_durable:
            self.dropped_unsynced_count += 1
            return False

        # Flush the SQLite files (db, -wal, -shm, -journal) into stable_dir
        src_dir = self._live_dir / ledger_subdir
        dst_dir = self._stable_dir / ledger_subdir
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("ledger.db", "ledger.db-wal", "ledger.db-shm", "ledger.db-journal"):
            s = src_dir / fname
            d = dst_dir / fname
            if s.exists():
                shutil.copy2(s, d)
            elif d.exists():
                d.unlink()
        self.flush_count += 1
        return True

    def flush_vault_file_if_synced(
        self, rel_path: Path, *, did_file_fsync: bool, did_dir_fsync: bool
    ) -> bool:
        """Flush a staged vault file to stable storage ONLY when both file and dir fsync occurred."""
        if not (did_file_fsync and did_dir_fsync):
            self.dropped_unsynced_count += 1
            return False
        src = self._live_dir / rel_path
        dst = self._stable_dir / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        self.flush_count += 1
        return True

    def simulate_power_loss(self) -> None:
        """Destroy volatile cache (`live_dir`) and boot cleanly from `stable_dir`."""
        if self._live_dir.exists():
            shutil.rmtree(self._live_dir)
        shutil.copytree(self._stable_dir, self._live_dir)
