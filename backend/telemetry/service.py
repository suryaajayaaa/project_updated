"""Modular synthetic decoy telemetry collector and Graph A feedback merger."""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from deception.manager import DeceptionManager
from investigation.engine import InvestigationStore
from investigation.models import SecurityEventInput
from telemetry.models import DecoyTelemetryRecord

INTERACTION_BY_TYPE: Dict[str, str] = {
    "fake_document": "Decoy Document Access",
    "fake_database": "Decoy Database Access",
    "credential": "Synthetic Credential Interaction",
    "decoy_server": "Simulated Service Access",
    "application": "Simulated Metadata Read",
    "network_service": "Simulated Session Redirection",
    "directory": "Simulated Metadata Read",
    "decoy_device": "Simulated Service Access",
}


class TelemetryService:
    """Collects validated synthetic decoy telemetry and merges it into Graph A."""

    def __init__(self, inv_store: InvestigationStore, deception_mgr: DeceptionManager) -> None:
        self.inv_store = inv_store
        self.repo = inv_store.repo
        self.deception_mgr = deception_mgr
        self.records: List[DecoyTelemetryRecord] = []
        self._seen_keys: set[Tuple[str, str, str]] = set()
        self._seq = 0
        if self.repo is not None:
            for t_dict in self.repo.load_telemetry():
                rec = DecoyTelemetryRecord(**t_dict)
                self.records.append(rec)
                self._seen_keys.add((rec.incidentId, rec.resourceId, rec.graphVersion))
                try:
                    num = int(rec.telemetryId.split("-")[-1])
                    self._seq = max(self._seq, num)
                except ValueError:
                    pass

    @staticmethod
    def _extract_resource_id(raw_resource: str) -> str:
        return raw_resource.strip().split(" ")[0].strip()

    def simulate_and_merge(
        self,
        incident_id: str,
        raw_resource_id: str,
        decision_id: Optional[str] = None,
        interaction_type: Optional[str] = None,
    ) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
        """Validate incident/resource/decision, record telemetry, and merge into Graph A."""
        inc = self.inv_store.incidents.get(incident_id)
        if not inc:
            return None, f"Incident '{incident_id}' not found."

        resource_id = self._extract_resource_id(raw_resource_id)
        if not self.deception_mgr.graph_b.has_node(resource_id):
            return None, f"Synthetic decoy resource '{resource_id}' does not exist in Graph B."

        if decision_id is not None:
            if not any(d.decisionId == decision_id for d in self.deception_mgr.decisions):
                return None, f"Decision '{decision_id}' not found."

        latest_snap = self.deception_mgr.snapshots[-1]
        graph_version = latest_snap.snapshotId
        dedup_key = (incident_id, resource_id, graph_version)
        if dedup_key in self._seen_keys:
            return None, (
                f"Duplicate telemetry prevented: interaction for {incident_id} on "
                f"{resource_id} in {graph_version} was already merged."
            )

        node_data = self.deception_mgr.graph_b.nodes[resource_id]
        node_type = str(node_data.get("type", "fake_document"))
        resolved_interaction = interaction_type or INTERACTION_BY_TYPE.get(
            node_type, "Simulated Decoy Interaction"
        )

        self._seq += 1
        tel_id = f"TEL-{self._seq:04d}"
        evt_id = f"EVT-SIM-{self._seq:04d}"
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        session_id = inc.relatedSessions[0] if inc.relatedSessions else "SES-SIM"

        record = DecoyTelemetryRecord(
            telemetryId=tel_id,
            incidentId=inc.id,
            decisionId=decision_id,
            resourceId=resource_id,
            sessionId=session_id,
            interactionType=resolved_interaction,
            associatedStrategy=inc.selectedStrategy,
            graphVersion=graph_version,
            timestamp=now,
            evidenceOrigin="Simulated Decoy Telemetry",
            feedbackStatus="Merged into Graph A",
            detail=(
                f"Simulated {resolved_interaction} on {resource_id} ({graph_version}) "
                f"generated synthetic feedback event {evt_id} in Graph A."
            ),
        )

        # Preserve original observed-evidence confidence while updating Graph A & suspicion
        original_confidence = inc.evidenceConfidence
        original_confidence_reason = inc.confidenceReason

        sim_event = SecurityEventInput(
            eventId=evt_id,
            timestamp=now,
            sourceIp=inc.relatedIps[0] if inc.relatedIps else "198.51.100.74",
            destinationIp="10.99.2.15",
            userId=inc.affectedUsers[0] if inc.affectedUsers else "u_sim",
            deviceId=inc.affectedDevices[0] if inc.affectedDevices else "DEV-SIM",
            sessionId=session_id,
            eventType="decoy_interaction",
            severity="Critical",
            description=f"Simulated decoy telemetry ({tel_id}) on {resource_id} [{graph_version}].",
            sourceSystem="ADM Decoy Sensor (Simulated)",
            evidenceOrigin="Simulated Decoy Telemetry",
            incidentId=inc.id,
        )
        self.inv_store.ingest_event(sim_event)
        self.inv_store.run_investigation(event_ids=[evt_id])

        # Never inflate real-world observed-evidence confidence solely from simulated decoy telemetry
        updated_inc = self.inv_store.incidents[inc.id].model_copy(
            update={
                "evidenceConfidence": original_confidence,
                "confidenceReason": (
                    f"{original_confidence_reason} (Simulated decoy telemetry {tel_id} merged; "
                    "observed-evidence confidence preserved.)"
                ),
            }
        )
        self.inv_store.incidents[inc.id] = updated_inc

        self._seen_keys.add(dedup_key)
        self.records.insert(0, record)
        if self.repo is not None:
            self.repo.save_telemetry(record.model_dump())
        self.inv_store._record_audit(
            "Decoy Telemetry",
            f"Simulated {tel_id} on {resource_id} ({graph_version}) merged into Graph A for {inc.id}.",
            "Info",
        )

        return {
            "telemetry": record.model_dump(),
            "incident": updated_inc.model_dump(),
            "graphA": self.inv_store.graphs[inc.id].model_dump(),
        }, None
