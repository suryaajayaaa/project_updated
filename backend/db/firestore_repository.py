"""Firestore repository adapter scoped per verified Firebase UID."""

from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, List, Optional


def _get_firestore_client():
    """Initialize and return an authorized Firestore client from server-side credentials."""
    try:
        import firebase_admin
        from firebase_admin import credentials, firestore
    except ImportError as exc:
        raise RuntimeError(
            "firebase-admin is not installed; cannot use ADM_STORAGE_MODE=firestore."
        ) from exc

    if not firebase_admin._apps:
        sa_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
        sa_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
        if sa_json:
            try:
                cred_info = json.loads(sa_json)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    "FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON."
                ) from exc
            cred = credentials.Certificate(cred_info)
            firebase_admin.initialize_app(cred)
        elif sa_path:
            if not os.path.isfile(sa_path):
                raise RuntimeError(
                    "GOOGLE_APPLICATION_CREDENTIALS points to a missing file."
                )
            cred = credentials.Certificate(sa_path)
            firebase_admin.initialize_app(cred)
        else:
            raise RuntimeError(
                "Firestore storage requires FIREBASE_SERVICE_ACCOUNT_JSON or GOOGLE_APPLICATION_CREDENTIALS."
            )

    return firestore.client()


class FirestoreRepository:
    """Firestore persistence adapter compatible with SQLiteRepository."""

    SCHEMA_VERSION = 1
    COLLECTIONS = (
        "adm_events",
        "adm_incidents",
        "adm_graphs_a",
        "adm_snapshots",
        "adm_decisions",
        "adm_telemetry",
        "adm_simulation_runs",
        "adm_audit_logs",
        "adm_reports",
    )

    def __init__(self, uid: str, client: Optional[Any] = None) -> None:
        if not uid or not isinstance(uid, str):
            raise ValueError("FirestoreRepository requires a non-empty verified uid.")
        self.uid = uid
        self._client = client if client is not None else _get_firestore_client()
        self.db_path = f"firestore:users/{uid}"

    def _col(self, name: str):
        return self._client.collection("users").document(self.uid).collection(name)

    def get_schema_version(self) -> int:
        return self.SCHEMA_VERSION

    def is_empty(self) -> bool:
        docs = list(self._col("adm_events").limit(1).stream())
        return len(docs) == 0

    def save_event(self, event_dict: Dict[str, Any]) -> None:
        doc_id = str(event_dict["eventId"])
        self._col("adm_events").document(doc_id).set(dict(event_dict))

    def load_events(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_events").stream()]
        docs.sort(key=lambda d: str(d.get("timestamp", "")))
        return docs

    def save_incident(self, incident_dict: Dict[str, Any]) -> None:
        doc_id = str(incident_dict["id"])
        self._col("adm_incidents").document(doc_id).set(dict(incident_dict))

    def load_incidents(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_incidents").stream()]
        docs.sort(key=lambda d: str(d.get("id", "")))
        return docs

    def save_graph_a(self, incident_id: str, graph_dict: Dict[str, Any]) -> None:
        self._col("adm_graphs_a").document(str(incident_id)).set(
            {"incidentId": incident_id, "graph": dict(graph_dict)}
        )

    def load_graphs_a(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for d in self._col("adm_graphs_a").stream():
            data = d.to_dict() or {}
            inc_id = str(data.get("incidentId") or d.id)
            out[inc_id] = data.get("graph", {})
        return out

    def save_snapshot(self, snap_dict: Dict[str, Any]) -> None:
        doc_id = str(snap_dict["snapshotId"])
        self._col("adm_snapshots").document(doc_id).set(dict(snap_dict))

    def load_snapshots(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_snapshots").stream()]
        docs.sort(key=lambda d: str(d.get("timestamp", "")))
        return docs

    def save_decision(self, dec_dict: Dict[str, Any]) -> None:
        doc_id = str(dec_dict["decisionId"])
        self._col("adm_decisions").document(doc_id).set(dict(dec_dict))

    def load_decisions(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_decisions").stream()]
        docs.sort(key=lambda d: str(d.get("timestamp", "")), reverse=True)
        return docs

    def save_telemetry(self, tel_dict: Dict[str, Any]) -> None:
        doc_id = str(tel_dict["telemetryId"])
        self._col("adm_telemetry").document(doc_id).set(dict(tel_dict))

    def load_telemetry(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_telemetry").stream()]
        docs.sort(key=lambda d: str(d.get("timestamp", "")), reverse=True)
        return docs

    def save_simulation_run(
        self,
        scenario_id: str,
        status: str,
        result_dict: Dict[str, Any],
    ) -> None:
        run_id = f"{scenario_id}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"
        self._col("adm_simulation_runs").document(run_id).set(
            {
                "scenarioId": scenario_id,
                "status": status,
                "result": dict(result_dict),
                "createdAt": datetime.now(timezone.utc).isoformat(),
            }
        )

    def save_audit_log(self, log_dict: Dict[str, Any]) -> None:
        doc_id = str(log_dict["logId"])
        self._col("adm_audit_logs").document(doc_id).set(dict(log_dict))

    def load_audit_logs(self) -> List[Dict[str, Any]]:
        docs = [d.to_dict() for d in self._col("adm_audit_logs").stream()]
        docs.sort(key=lambda d: str(d.get("timestamp", "")), reverse=True)
        return docs

    def save_report(self, report_dict: Dict[str, Any]) -> None:
        doc_id = str(report_dict["reportId"])
        self._col("adm_reports").document(doc_id).set(dict(report_dict))

    def load_reports(self, incident_id: Optional[str] = None) -> List[Dict[str, Any]]:
        col = self._col("adm_reports")
        if incident_id:
            docs = [d.to_dict() for d in col.where("incidentId", "==", incident_id).stream()]
        else:
            docs = [d.to_dict() for d in col.stream()]
        docs.sort(key=lambda d: str(d.get("createdAt", "")), reverse=True)
        return docs

    def clear_all(self) -> None:
        """Delete only this user's ADM documents using batched writes."""
        for name in self.COLLECTIONS:
            docs = list(self._col(name).stream())
            for i in range(0, len(docs), 400):
                batch = self._client.batch()
                for doc in docs[i : i + 400]:
                    batch.delete(doc.reference)
                batch.commit()

    def close(self) -> None:
        pass
