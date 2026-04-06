import json
import sqlite3
import threading
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional


class Storage:
    def __init__(self, db_path: str):
        self._db_path = str(Path(db_path))
        self._lock = threading.Lock()
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA foreign_keys=ON;")

                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS connections (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        scan_number INTEGER NOT NULL,
                        protocol TEXT NOT NULL,
                        local_ip TEXT NOT NULL,
                        local_port INTEGER NOT NULL,
                        remote_ip TEXT NOT NULL,
                        remote_port INTEGER NOT NULL,
                        state TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        process_name TEXT NOT NULL,
                        country TEXT NOT NULL,
                        country_code TEXT NOT NULL,
                        city TEXT NOT NULL,
                        isp TEXT NOT NULL,
                        org TEXT NOT NULL,
                        asn TEXT NOT NULL,
                        as_name TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        risk_level TEXT NOT NULL,
                        risk_reasons_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_connections_ts ON connections(ts);
                    CREATE INDEX IF NOT EXISTS idx_connections_remote_ip ON connections(remote_ip);
                    CREATE INDEX IF NOT EXISTS idx_connections_risk_level ON connections(risk_level);
                    CREATE INDEX IF NOT EXISTS idx_connections_process ON connections(process_name);

                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        scan_number INTEGER NOT NULL,
                        incident_key TEXT NOT NULL,
                        remote_ip TEXT NOT NULL,
                        remote_port INTEGER NOT NULL,
                        process_name TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        country TEXT NOT NULL,
                        org TEXT NOT NULL,
                        asn TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        risk_level TEXT NOT NULL,
                        reasons_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
                    CREATE INDEX IF NOT EXISTS idx_alerts_incident_key ON alerts(incident_key);
                    CREATE INDEX IF NOT EXISTS idx_alerts_process ON alerts(process_name);
                    CREATE INDEX IF NOT EXISTS idx_alerts_risk_level ON alerts(risk_level);

                    CREATE TABLE IF NOT EXISTS incidents (
                        incident_key TEXT PRIMARY KEY,
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        count INTEGER NOT NULL,
                        max_risk_score INTEGER NOT NULL,
                        max_risk_level TEXT NOT NULL,
                        remote_ip TEXT NOT NULL,
                        remote_port INTEGER NOT NULL,
                        process_name TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        country TEXT NOT NULL,
                        org TEXT NOT NULL,
                        asn TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        last_reasons_json TEXT NOT NULL,
                        status TEXT NOT NULL,
                        owner TEXT NOT NULL DEFAULT '',
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        case_updated_at TEXT NOT NULL DEFAULT '',
                        use_case TEXT NOT NULL DEFAULT '',
                        severity TEXT NOT NULL DEFAULT 'low',
                        confidence TEXT NOT NULL DEFAULT 'low',
                        evidence_json TEXT NOT NULL DEFAULT '{}',
                        actions_json TEXT NOT NULL DEFAULT '[]',
                        analysis_updated_at TEXT NOT NULL DEFAULT ''
                    );

                    CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen);
                    CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
                    CREATE INDEX IF NOT EXISTS idx_incidents_remote_ip ON incidents(remote_ip);
                    CREATE INDEX IF NOT EXISTS idx_incidents_max_risk ON incidents(max_risk_score);

                    CREATE TABLE IF NOT EXISTS incident_comments (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_key TEXT NOT NULL,
                        ts TEXT NOT NULL,
                        author TEXT NOT NULL,
                        body TEXT NOT NULL,
                        FOREIGN KEY(incident_key) REFERENCES incidents(incident_key) ON DELETE CASCADE
                    );

                    CREATE INDEX IF NOT EXISTS idx_incident_comments_key_ts ON incident_comments(incident_key, ts);
                    """
                )

                cols = {r["name"] for r in conn.execute("PRAGMA table_info(incidents);").fetchall()}
                if "owner" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN owner TEXT NOT NULL DEFAULT ''")
                if "tags_json" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'")
                if "case_updated_at" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN case_updated_at TEXT NOT NULL DEFAULT ''")
                if "use_case" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN use_case TEXT NOT NULL DEFAULT ''")
                if "severity" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN severity TEXT NOT NULL DEFAULT 'low'")
                if "confidence" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN confidence TEXT NOT NULL DEFAULT 'low'")
                if "evidence_json" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '{}'")
                if "actions_json" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN actions_json TEXT NOT NULL DEFAULT '[]'")
                if "analysis_updated_at" not in cols:
                    conn.execute("ALTER TABLE incidents ADD COLUMN analysis_updated_at TEXT NOT NULL DEFAULT ''")

                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_use_case ON incidents(use_case)")

                conn.commit()
            finally:
                conn.close()

    def prune_alerts(self, keep_days: int) -> None:
        if keep_days <= 0:
            return
        cutoff = datetime.now(timezone.utc) - timedelta(days=keep_days)
        cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff_str,))
                conn.commit()
            finally:
                conn.close()

    def prune(self, keep_days: int) -> None:
        if keep_days <= 0:
            return
        cutoff = datetime.now(timezone.utc) - timedelta(days=keep_days)
        cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM connections WHERE ts < ?", (cutoff_str,))
                conn.commit()
            finally:
                conn.close()

    def insert_connections(self, ts: str, scan_number: int, connections: Iterable) -> None:
        rows = []
        for c in connections:
            d = c.to_dict() if hasattr(c, "to_dict") else asdict(c)
            rows.append(
                (
                    ts,
                    scan_number,
                    d.get("protocol", ""),
                    d.get("local_ip", ""),
                    int(d.get("local_port") or 0),
                    d.get("remote_ip", "") or "",
                    int(d.get("remote_port") or 0),
                    d.get("state", "") or "",
                    int(d.get("pid") or 0),
                    d.get("process_name", "") or "",
                    d.get("country", "") or "",
                    d.get("country_code", "") or "",
                    d.get("city", "") or "",
                    d.get("isp", "") or "",
                    d.get("org", "") or "",
                    d.get("asn", "") or "",
                    d.get("as_name", "") or "",
                    d.get("hostname", "") or "",
                    int(d.get("risk_score") or 0),
                    d.get("risk_level", "") or "",
                    json.dumps(d.get("risk_reasons") or [], ensure_ascii=False),
                )
            )

        if not rows:
            return

        with self._lock:
            conn = self._connect()
            try:
                conn.executemany(
                    """
                    INSERT INTO connections (
                        ts, scan_number, protocol,
                        local_ip, local_port, remote_ip, remote_port,
                        state, pid, process_name,
                        country, country_code, city, isp, org, asn, as_name, hostname,
                        risk_score, risk_level, risk_reasons_json
                    ) VALUES (
                        ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?
                    )
                    """,
                    rows,
                )
                conn.commit()
            finally:
                conn.close()

    def insert_alert_events(self, ts: str, scan_number: int, events: Iterable[dict]) -> None:
        rows = []
        for e in events:
            rows.append(
                (
                    ts,
                    scan_number,
                    e.get("incident_key", "") or "",
                    e.get("remote_ip", "") or "",
                    int(e.get("remote_port") or 0),
                    e.get("process_name", "") or "",
                    int(e.get("pid") or 0),
                    e.get("country", "") or "",
                    e.get("org", "") or "",
                    e.get("asn", "") or "",
                    e.get("hostname", "") or "",
                    int(e.get("risk_score") or 0),
                    e.get("risk_level", "") or "",
                    json.dumps(e.get("reasons") or [], ensure_ascii=False),
                )
            )

        if not rows:
            return

        with self._lock:
            conn = self._connect()
            try:
                conn.executemany(
                    """
                    INSERT INTO alerts (
                        ts, scan_number, incident_key,
                        remote_ip, remote_port, process_name, pid,
                        country, org, asn, hostname,
                        risk_score, risk_level, reasons_json
                    ) VALUES (
                        ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?
                    )
                    """,
                    rows,
                )
                conn.commit()
            finally:
                conn.close()

    def upsert_incident(
        self,
        incident_key: str,
        ts: str,
        remote_ip: str,
        remote_port: int,
        process_name: str,
        pid: int,
        country: str,
        org: str,
        asn: str,
        hostname: str,
        risk_score: int,
        risk_level: str,
        reasons: list[str],
        status: str = "open",
    ) -> None:
        reasons_json = json.dumps(reasons or [], ensure_ascii=False)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_key, first_seen, last_seen, count,
                        max_risk_score, max_risk_level,
                        remote_ip, remote_port, process_name, pid,
                        country, org, asn, hostname,
                        last_reasons_json, status,
                        owner, tags_json, case_updated_at
                    ) VALUES (
                        ?, ?, ?, ?,
                        ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?,
                        ?, ?, ?
                    )
                    ON CONFLICT(incident_key) DO UPDATE SET
                        last_seen=excluded.last_seen,
                        count=incidents.count + 1,
                        max_risk_score=CASE WHEN excluded.max_risk_score > incidents.max_risk_score THEN excluded.max_risk_score ELSE incidents.max_risk_score END,
                        max_risk_level=CASE
                            WHEN excluded.max_risk_score > incidents.max_risk_score THEN excluded.max_risk_level
                            ELSE incidents.max_risk_level
                        END,
                        remote_ip=excluded.remote_ip,
                        remote_port=excluded.remote_port,
                        process_name=excluded.process_name,
                        pid=excluded.pid,
                        country=excluded.country,
                        org=excluded.org,
                        asn=excluded.asn,
                        hostname=excluded.hostname,
                        last_reasons_json=excluded.last_reasons_json,
                        status=incidents.status,
                        owner=incidents.owner,
                        tags_json=incidents.tags_json,
                        case_updated_at=incidents.case_updated_at
                    """,
                    (
                        incident_key,
                        ts,
                        ts,
                        1,
                        int(risk_score or 0),
                        risk_level or "Safe",
                        remote_ip or "",
                        int(remote_port or 0),
                        process_name or "",
                        int(pid or 0),
                        country or "",
                        org or "",
                        asn or "",
                        hostname or "",
                        reasons_json,
                        status,
                        "",
                        "[]",
                        "",
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_incident(self, incident_key: str) -> Optional[dict]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM incidents WHERE incident_key = ?", (incident_key,)).fetchone()
                if not row:
                    return None
                d = dict(row)
                d["last_reasons"] = json.loads(d.pop("last_reasons_json") or "[]")
                d["tags"] = json.loads(d.pop("tags_json") or "[]")
                d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
                d["actions"] = json.loads(d.pop("actions_json") or "[]")
                return d
            finally:
                conn.close()

    def update_incident_case(
        self,
        incident_key: str,
        status: Optional[str] = None,
        owner: Optional[str] = None,
        tags: Optional[object] = None,
        ts: Optional[str] = None,
    ) -> bool:
        updates = []
        params: list = []
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if owner is not None:
            updates.append("owner = ?")
            params.append(owner)
        if tags is not None:
            if isinstance(tags, str):
                parts = [p.strip() for p in tags.split(",")]
                tags_list = [p for p in parts if p]
            elif isinstance(tags, list):
                tags_list = [str(x).strip() for x in tags if str(x).strip()]
            else:
                tags_list = []
            updates.append("tags_json = ?")
            params.append(json.dumps(tags_list, ensure_ascii=False))
        if not updates:
            return False

        if not ts:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        updates.append("case_updated_at = ?")
        params.append(ts)
        params.append(incident_key)

        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE incidents SET " + ", ".join(updates) + " WHERE incident_key = ?",
                    params,
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def add_incident_comment(self, incident_key: str, author: str, body: str, ts: Optional[str] = None) -> bool:
        author = (author or "").strip()
        body = (body or "").strip()
        if not body:
            return False
        if not ts:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                exists = conn.execute(
                    "SELECT 1 FROM incidents WHERE incident_key = ?",
                    (incident_key,),
                ).fetchone()
                if not exists:
                    return False
                conn.execute(
                    "INSERT INTO incident_comments (incident_key, ts, author, body) VALUES (?, ?, ?, ?)",
                    (incident_key, ts, author or "analyst", body),
                )
                conn.execute(
                    "UPDATE incidents SET case_updated_at = ? WHERE incident_key = ?",
                    (ts, incident_key),
                )
                conn.commit()
                return True
            finally:
                conn.close()

    def list_incident_comments(self, incident_key: str, limit: int = 50, offset: int = 0) -> dict:
        limit = max(1, min(int(limit or 50), 200))
        offset = max(0, int(offset or 0))
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM incident_comments WHERE incident_key = ?",
                    (incident_key,),
                ).fetchone()["cnt"]
                rows = conn.execute(
                    "SELECT id, incident_key, ts, author, body FROM incident_comments WHERE incident_key = ? ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                    (incident_key, limit, offset),
                ).fetchall()
                items = [dict(r) for r in rows]
                return {"total": int(total), "items": items, "limit": limit, "offset": offset}
            finally:
                conn.close()

    def update_incident_analysis(
        self,
        incident_key: str,
        use_case: Optional[str] = None,
        severity: Optional[str] = None,
        confidence: Optional[str] = None,
        evidence: Optional[dict] = None,
        actions: Optional[list[str]] = None,
        ts: Optional[str] = None,
    ) -> bool:
        updates = []
        params: list = []
        if use_case is not None:
            updates.append("use_case = ?")
            params.append(use_case)
        if severity is not None:
            updates.append("severity = ?")
            params.append(severity)
        if confidence is not None:
            updates.append("confidence = ?")
            params.append(confidence)
        if evidence is not None:
            updates.append("evidence_json = ?")
            params.append(json.dumps(evidence, ensure_ascii=False))
        if actions is not None:
            updates.append("actions_json = ?")
            params.append(json.dumps(actions, ensure_ascii=False))
        if not updates:
            return False
        if not ts:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        updates.append("analysis_updated_at = ?")
        params.append(ts)
        params.append(incident_key)
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE incidents SET " + ", ".join(updates) + " WHERE incident_key = ?",
                    params,
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def fetch_connection_timestamps_for_key(
        self,
        remote_ip: str,
        remote_port: int,
        process_name: str,
        since_ts: str,
        limit: int = 40,
    ) -> list[str]:
        limit = max(1, min(int(limit or 40), 200))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT ts FROM connections
                    WHERE ts >= ? AND remote_ip = ? AND remote_port = ? AND lower(process_name) = lower(?)
                    ORDER BY ts DESC
                    LIMIT ?
                    """,
                    (since_ts, remote_ip, int(remote_port or 0), process_name or "", limit),
                ).fetchall()
                return [r["ts"] for r in rows]
            finally:
                conn.close()

    def fetch_alert_timestamps_for_incident(self, incident_key: str, since_ts: str, limit: int = 60) -> list[str]:
        limit = max(1, min(int(limit or 60), 500))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT ts FROM alerts
                    WHERE ts >= ? AND incident_key = ?
                    ORDER BY ts DESC
                    LIMIT ?
                    """,
                    (since_ts, incident_key or "", limit),
                ).fetchall()
                return [r["ts"] for r in rows]
            finally:
                conn.close()

    def count_alert_events_for_incident(self, incident_key: str, since_ts: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alerts WHERE ts >= ? AND incident_key = ?",
                    (since_ts, incident_key or ""),
                ).fetchone()
                return int(row["cnt"] or 0)
            finally:
                conn.close()

    def count_distinct_remote_ips_for_process_alerts(self, process_name: str, since_ts: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(DISTINCT remote_ip) AS cnt
                    FROM alerts
                    WHERE ts >= ? AND lower(process_name) = lower(?) AND remote_ip <> ''
                    """,
                    (since_ts, process_name or ""),
                ).fetchone()
                return int(row["cnt"] or 0)
            finally:
                conn.close()

    def count_distinct_remote_ips_for_process(self, process_name: str, since_ts: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(DISTINCT remote_ip) AS cnt
                    FROM connections
                    WHERE ts >= ? AND remote_port > 0 AND lower(process_name) = lower(?) AND remote_ip <> ''
                    """,
                    (since_ts, process_name or ""),
                ).fetchone()
                return int(row["cnt"] or 0)
            finally:
                conn.close()

    def count_connections_for_key(self, remote_ip: str, remote_port: int, process_name: str, since_ts: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM connections
                    WHERE ts >= ? AND remote_ip = ? AND remote_port = ? AND lower(process_name) = lower(?)
                    """,
                    (since_ts, remote_ip, int(remote_port or 0), process_name or ""),
                ).fetchone()
                return int(row["cnt"] or 0)
            finally:
                conn.close()

    def query_connections(
        self,
        limit: int,
        offset: int,
        risk_level: Optional[str] = None,
        query: Optional[str] = None,
        since_ts: Optional[str] = None,
    ) -> dict:
        limit = max(1, min(int(limit or 200), 1000))
        offset = max(0, int(offset or 0))

        where = []
        params: list = []

        if since_ts:
            where.append("ts >= ?")
            params.append(since_ts)

        if risk_level and risk_level != "all":
            where.append("risk_level = ?")
            params.append(risk_level)

        if query:
            q = f"%{query.strip().lower()}%"
            where.append(
                "("
                "lower(remote_ip) LIKE ? OR "
                "lower(process_name) LIKE ? OR "
                "lower(country) LIKE ? OR "
                "lower(org) LIKE ? OR "
                "lower(hostname) LIKE ? OR "
                "lower(asn) LIKE ?"
                ")"
            )
            params.extend([q, q, q, q, q, q])

        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        sql_count = "SELECT COUNT(*) AS cnt FROM connections" + where_sql
        sql_data = (
            "SELECT * FROM connections"
            + where_sql
            + " ORDER BY ts DESC, risk_score DESC LIMIT ? OFFSET ?"
        )

        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(sql_count, params).fetchone()["cnt"]
                data_params = params + [limit, offset]
                rows = conn.execute(sql_data, data_params).fetchall()
                items = []
                for r in rows:
                    d = dict(r)
                    d["risk_reasons"] = json.loads(d.pop("risk_reasons_json") or "[]")
                    items.append(d)
                return {"total": int(total), "items": items, "limit": limit, "offset": offset}
            finally:
                conn.close()

    def query_incidents(
        self,
        limit: int,
        offset: int,
        status: str = "open",
        query: Optional[str] = None,
        owner: Optional[str] = None,
    ) -> dict:
        limit = max(1, min(int(limit or 100), 500))
        offset = max(0, int(offset or 0))

        where = []
        params: list = []

        if status and status != "all":
            if "," in status:
                statuses = [s.strip() for s in status.split(",") if s.strip()]
                if statuses:
                    where.append("status IN (" + ",".join(["?"] * len(statuses)) + ")")
                    params.extend(statuses)
            else:
                where.append("status = ?")
                params.append(status)

        if owner:
            where.append("lower(owner) = ?")
            params.append(owner.strip().lower())

        if query:
            q = f"%{query.strip().lower()}%"
            where.append(
                "("
                "lower(remote_ip) LIKE ? OR "
                "lower(process_name) LIKE ? OR "
                "lower(country) LIKE ? OR "
                "lower(org) LIKE ? OR "
                "lower(hostname) LIKE ? OR "
                "lower(asn) LIKE ? OR "
                "lower(owner) LIKE ? OR "
                "lower(tags_json) LIKE ? OR "
                "lower(use_case) LIKE ?"
                ")"
            )
            params.extend([q, q, q, q, q, q, q, q, q])

        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        sql_count = "SELECT COUNT(*) AS cnt FROM incidents" + where_sql
        sql_data = (
            "SELECT * FROM incidents"
            + where_sql
            + " ORDER BY status ASC, last_seen DESC, max_risk_score DESC LIMIT ? OFFSET ?"
        )

        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(sql_count, params).fetchone()["cnt"]
                rows = conn.execute(sql_data, params + [limit, offset]).fetchall()
                items = []
                for r in rows:
                    d = dict(r)
                    d["last_reasons"] = json.loads(d.pop("last_reasons_json") or "[]")
                    d["tags"] = json.loads(d.pop("tags_json") or "[]")
                    d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
                    d["actions"] = json.loads(d.pop("actions_json") or "[]")
                    items.append(d)
                return {"total": int(total), "items": items, "limit": limit, "offset": offset}
            finally:
                conn.close()

