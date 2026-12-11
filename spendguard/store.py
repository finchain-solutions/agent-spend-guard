"""SQLite storage: authorizations, agent state and a hash-chained audit log.

Every check-and-reserve runs inside one `BEGIN IMMEDIATE` transaction, so two
agents (or two threads of one agent) can never both spend the last dollar.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS authorizations (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    team TEXT,
    idem_key TEXT,
    fingerprint TEXT NOT NULL,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    merchant TEXT NOT NULL,
    category TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL,
    findings TEXT NOT NULL,
    created_at REAL NOT NULL,
    decided_at REAL,
    decided_by TEXT,
    approved_at REAL,
    expires_at REAL,
    captured_amount INTEGER,
    captured_at REAL,
    nonce TEXT NOT NULL,
    UNIQUE (agent_id, idem_key)
);
CREATE INDEX IF NOT EXISTS auth_agent_time ON authorizations (agent_id, created_at);
CREATE INDEX IF NOT EXISTS auth_status ON authorizations (status, expires_at);

CREATE TABLE IF NOT EXISTS agent_state (
    agent_id TEXT PRIMARY KEY,
    frozen INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    updated_at REAL
);

CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    type TEXT NOT NULL,
    actor TEXT NOT NULL,
    agent_id TEXT,
    auth_id TEXT,
    data TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""

GENESIS = "0" * 64
# Money counted against budgets: held while pending or approved, the captured amount once captured.
COMMITTED = ("CASE status WHEN 'captured' THEN captured_amount "
             "WHEN 'approved' THEN amount WHEN 'pending_approval' THEN amount ELSE 0 END")


def _entry_hash(prev_hash, seq, ts, type_, actor, agent_id, auth_id, data) -> str:
    canonical = json.dumps([prev_hash, seq, round(ts, 6), type_, actor, agent_id, auth_id, data],
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._depth = 0
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)

    @contextmanager
    def transaction(self):
        with self._lock:
            outer = self._depth == 0
            if outer:
                self.db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if outer:
                    self.db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                self.db.execute("COMMIT")

    def rows(self, sql, params=()):
        with self._lock:
            return self.db.execute(sql, params).fetchall()

    def run(self, sql, params=()):
        with self._lock:
            return self.db.execute(sql, params)

    # -- authorizations ---------------------------------------------------
    def insert_authorization(self, a: dict) -> None:
        cols = list(a)
        self.run(f"INSERT INTO authorizations ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                 [a[c] for c in cols])

    def update_authorization(self, auth_id: str, **fields) -> None:
        sets = ", ".join(f"{k}=?" for k in fields)
        self.run(f"UPDATE authorizations SET {sets} WHERE id=?", [*fields.values(), auth_id])

    def get_authorization(self, auth_id: str):
        r = self.rows("SELECT * FROM authorizations WHERE id=?", (auth_id,))
        return dict(r[0]) if r else None

    def find_by_idempotency(self, agent_id: str, key: str):
        r = self.rows("SELECT * FROM authorizations WHERE agent_id=? AND idem_key=?", (agent_id, key))
        return dict(r[0]) if r else None

    def list_authorizations(self, status=None, agent_id=None, limit=100) -> list:
        sql, params = "SELECT * FROM authorizations WHERE 1=1", []
        if status:
            sql += " AND status=?"
            params.append(status)
        if agent_id:
            sql += " AND agent_id=?"
            params.append(agent_id)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self.rows(sql, params)]

    def stale(self, now: float) -> list:
        return [dict(r) for r in self.rows(
            "SELECT * FROM authorizations WHERE status IN ('approved','pending_approval') AND expires_at<=?",
            (now,))]

    def committed(self, since: float, agent_id=None, team=None) -> int:
        sql, params = f"SELECT COALESCE(SUM({COMMITTED}),0) AS s FROM authorizations WHERE created_at>=?", [since]
        if agent_id is not None:
            sql += " AND agent_id=?"
            params.append(agent_id)
        if team is not None:
            sql += " AND team=?"
            params.append(team)
        return int(self.rows(sql, params)[0]["s"])

    def count_requests(self, agent_id: str, since: float) -> int:
        """All requests count, denied ones too: an agent stuck in a retry loop must be throttled."""
        return int(self.rows("SELECT COUNT(*) AS n FROM authorizations WHERE agent_id=? AND created_at>=?",
                             (agent_id, since))[0]["n"])

    def merchant_committed(self, agent_id: str, merchant: str, since: float) -> int:
        return int(self.rows(f"SELECT COALESCE(SUM({COMMITTED}),0) AS s FROM authorizations WHERE agent_id=? "
                             "AND merchant=? AND created_at>=?", (agent_id, merchant, since))[0]["s"])

    def merchant_seen(self, agent_id: str, merchant: str) -> bool:
        """True if a human approved, or the agent completed, a payment to this merchant before."""
        return bool(self.rows("SELECT 1 FROM authorizations WHERE agent_id=? AND merchant=? "
                              "AND approved_at IS NOT NULL LIMIT 1", (agent_id, merchant)))

    # -- agent state ------------------------------------------------------
    def is_frozen(self, agent_id: str) -> bool:
        r = self.rows("SELECT frozen FROM agent_state WHERE agent_id=?", (agent_id,))
        return bool(r and r[0]["frozen"])

    def set_frozen(self, agent_id: str, frozen: bool, reason, now: float) -> None:
        self.run("INSERT INTO agent_state (agent_id, frozen, reason, updated_at) VALUES (?,?,?,?) "
                 "ON CONFLICT(agent_id) DO UPDATE SET frozen=excluded.frozen, reason=excluded.reason, "
                 "updated_at=excluded.updated_at", (agent_id, int(frozen), reason, now))

    # -- audit log --------------------------------------------------------
    def audit(self, type_: str, actor: str, data: dict, now: float, agent_id=None, auth_id=None) -> None:
        with self.transaction():
            last = self.rows("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
            prev = last[0]["hash"] if last else GENESIS
            seq = (last[0]["seq"] if last else 0) + 1
            body = json.dumps(data, sort_keys=True, ensure_ascii=False)
            digest = _entry_hash(prev, seq, now, type_, actor, agent_id, auth_id, body)
            self.run("INSERT INTO audit (seq, ts, type, actor, agent_id, auth_id, data, prev_hash, hash) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", (seq, now, type_, actor, agent_id, auth_id, body, prev, digest))

    def audit_entries(self, auth_id=None, limit=1000) -> list:
        sql, params = "SELECT * FROM audit", []
        if auth_id:
            sql += " WHERE auth_id=?"
            params.append(auth_id)
        rows = self.rows(sql + " ORDER BY seq LIMIT ?", [*params, limit])
        return [{**dict(r), "data": json.loads(r["data"])} for r in rows]

    def verify_audit(self) -> dict:
        """Recompute the chain. Any edited, deleted or reordered entry breaks it."""
        prev, expected_seq, count = GENESIS, 1, 0
        for r in self.rows("SELECT * FROM audit ORDER BY seq"):
            digest = _entry_hash(prev, r["seq"], r["ts"], r["type"], r["actor"], r["agent_id"],
                                 r["auth_id"], r["data"])
            if r["seq"] != expected_seq or r["prev_hash"] != prev or r["hash"] != digest:
                return {"ok": False, "entries": count, "broken_at": r["seq"]}
            prev, expected_seq, count = r["hash"], expected_seq + 1, count + 1
        return {"ok": True, "entries": count, "head": prev}
