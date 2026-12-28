"""Modular SQLite persistence repository for Adaptive Deception Mesh."""

from contextlib import contextmanager
import json
import os
import sqlite3
from typing import Any, Dict, Iterator, List, Optional

SCHEMA_VERSION = 1


class SQLiteRepository:
    """Persistent SQLite repository supporting restart recovery and transactions."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or os.environ.get(
            "ADM_DB_PATH",
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "adm.db"),
        )
        if self.db_path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._init_schema()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def _init_schema(self) -> None:
        with self._tx() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    is_duplicate INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graphs_a (
                    incident_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS graph_snapshots (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS deception_decisions (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS decoy_telemetry (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    telemetry_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    graph_version TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    UNIQUE (incident_id, resource_id, graph_version)
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scenario_id TEXT NOT NULL,
                    termination_reason TEXT,
                    cycle_count INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id TEXT UNIQUE NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reports (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            cur = conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            if cur is None:
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))

    def get_schema_version(self) -> int:
        row = self._conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
        return int(row["version"]) if row else 0

    def is_empty(self) -> bool:
        row = self._conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
        return int(row["cnt"]) == 0

    def save_event(self, event_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO events (event_id, is_duplicate, timestamp, payload_json) VALUES (?, ?, ?, ?)",
                (
                    event_dict["eventId"],
                    1 if event_dict.get("isDuplicate") else 0,
                    event_dict["timestamp"],
                    json.dumps(event_dict),
                ),
            )

    def load_events(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM events ORDER BY seq ASC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_incident(self, incident_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO incidents (incident_id, updated_at, payload_json)
                VALUES (?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (incident_dict["id"], incident_dict["updatedAt"], json.dumps(incident_dict)),
            )

    def load_incidents(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM incidents ORDER BY incident_id ASC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_graph_a(self, incident_id: str, graph_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO graphs_a (incident_id, payload_json)
                VALUES (?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET payload_json = excluded.payload_json
                """,
                (incident_id, json.dumps(graph_dict)),
            )

    def load_graphs_a(self) -> Dict[str, Dict[str, Any]]:
        rows = self._conn.execute("SELECT incident_id, payload_json FROM graphs_a").fetchall()
        return {r["incident_id"]: json.loads(r["payload_json"]) for r in rows}

    def save_snapshot(self, snap_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO graph_snapshots (snapshot_id, incident_id, timestamp, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    snap_dict["snapshotId"],
                    snap_dict["incidentId"],
                    snap_dict["timestamp"],
                    json.dumps(snap_dict),
                ),
            )

    def load_snapshots(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM graph_snapshots ORDER BY seq ASC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_decision(self, dec_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO deception_decisions (decision_id, incident_id, timestamp, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    dec_dict["decisionId"],
                    dec_dict["incidentId"],
                    dec_dict["timestamp"],
                    json.dumps(dec_dict),
                ),
            )

    def load_decisions(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM deception_decisions ORDER BY seq DESC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_telemetry(self, tel_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO decoy_telemetry (
                    telemetry_id, incident_id, resource_id, graph_version, timestamp, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    tel_dict["telemetryId"],
                    tel_dict["incidentId"],
                    tel_dict["resourceId"],
                    tel_dict["graphVersion"],
                    tel_dict["timestamp"],
                    json.dumps(tel_dict),
                ),
            )

    def load_telemetry(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM decoy_telemetry ORDER BY seq DESC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_simulation_run(
        self,
        scenario_id: str,
        termination_reason: Optional[str],
        cycle_count: int,
        timestamp: str,
        payload_dict: Dict[str, Any],
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO simulation_runs (scenario_id, termination_reason, cycle_count, timestamp, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scenario_id, termination_reason, cycle_count, timestamp, json.dumps(payload_dict)),
            )

    def save_audit_log(self, log_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO audit_logs (log_id, category, description, timestamp, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    log_dict["logId"],
                    log_dict["category"],
                    log_dict["description"],
                    log_dict["timestamp"],
                    json.dumps(log_dict),
                ),
            )

    def load_audit_logs(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM audit_logs ORDER BY seq DESC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def save_report(self, report_dict: Dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO reports (report_id, incident_id, engine, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report_dict["reportId"],
                    report_dict["incidentId"],
                    report_dict["engine"],
                    report_dict["createdAt"],
                    json.dumps(report_dict),
                ),
            )

    def load_reports(self, incident_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if incident_id:
            rows = self._conn.execute(
                "SELECT payload_json FROM reports WHERE incident_id = ? ORDER BY seq DESC",
                (incident_id,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT payload_json FROM reports ORDER BY seq DESC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def clear_all(self) -> None:
        with self._tx() as conn:
            for table in (
                "reports",
                "audit_logs",
                "simulation_runs",
                "decoy_telemetry",
                "deception_decisions",
                "graph_snapshots",
                "graphs_a",
                "incidents",
                "events",
            ):
                conn.execute(f"DELETE FROM {table}")

    def close(self) -> None:
        self._conn.close()
