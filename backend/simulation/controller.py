"""Bounded Adaptive Feedback Controller & Simulation Lab Scenarios."""

from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field
from deception.manager import DeceptionManager
from investigation.engine import InvestigationStore
from investigation.models import DeceptionStrategy, SecurityEventInput
from telemetry.service import TelemetryService

MAX_ADAPTIVE_CYCLES = 5

TerminationReason = Literal[
    "MAX_CYCLES_REACHED",
    "NO_NEW_TELEMETRY",
    "NO_ACTION_SELECTED",
    "SAFETY_VALIDATION_FAILED",
    "USER_STOPPED",
]


class SimulationRunRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1, max_length=64)
    max_cycles: int = Field(default=MAX_ADAPTIVE_CYCLES, ge=1, le=MAX_ADAPTIVE_CYCLES)


class SimulationStepRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)
    resource_id: Optional[str] = None
    force_unsafe: bool = False


class CycleRecord(BaseModel):
    cycle: int
    timestamp: str
    incidentId: str
    suspicionBefore: int
    suspicionAfter: int
    selectedStrategy: DeceptionStrategy
    safetyStatus: str
    executionStatus: str
    snapshotId: Optional[str] = None
    telemetryId: Optional[str] = None


SCENARIOS: List[Dict[str, object]] = [
    {
        "id": "sim-normal",
        "name": "Normal Activity",
        "description": "Routine employee login and dashboard query. Expects NO ACTION.",
        "expectedOutcome": "NO ACTION",
        "expectedSafety": "Skipped",
        "simulatedDecoyResource": None,
        "forceUnsafe": False,
        "events": [
            {
                "eventId": "EVT-SIM-N1",
                "timestamp": "2026-12-28T06:00:00Z",
                "sourceIp": "10.14.19.77",
                "destinationIp": "10.10.5.3",
                "userId": "u_anair",
                "deviceId": "DEV-LT-311",
                "sessionId": "SES-4510",
                "eventType": "application_activity",
                "severity": "Low",
                "description": "Routine read-only analytics dashboard query.",
                "sourceSystem": "Web App Firewall (Synthetic)",
            }
        ],
    },
    {
        "id": "sim-compromise",
        "name": "Account Compromise",
        "description": "Failed logins, unfamiliar login, API enumeration, and restricted resource access.",
        "expectedOutcome": "LURE",
        "expectedSafety": "Passed",
        "simulatedDecoyResource": "srv-01",
        "forceUnsafe": False,
        "events": [
            {
                "eventId": "EVT-SIM-C1",
                "timestamp": "2026-12-28T06:10:00Z",
                "sourceIp": "198.51.100.74",
                "destinationIp": "10.10.1.5",
                "userId": "u_rkumar",
                "deviceId": "DEV-EXT-881",
                "sessionId": "SES-3402",
                "eventType": "failed_login",
                "severity": "Medium",
                "description": "Repeated failed SSO attempts.",
                "sourceSystem": "Synthetic IdP",
            },
            {
                "eventId": "EVT-SIM-C2",
                "timestamp": "2026-12-28T06:12:00Z",
                "sourceIp": "198.51.100.74",
                "destinationIp": "10.10.1.5",
                "userId": "u_rkumar",
                "deviceId": "DEV-EXT-881",
                "sessionId": "SES-3402",
                "eventType": "unfamiliar_login",
                "severity": "High",
                "description": "Unfamiliar login from external device.",
                "sourceSystem": "Synthetic Auth GW",
            },
            {
                "eventId": "EVT-SIM-C3",
                "timestamp": "2026-12-28T06:14:00Z",
                "sourceIp": "198.51.100.74",
                "destinationIp": "10.10.4.22",
                "userId": "u_rkumar",
                "deviceId": "DEV-EXT-881",
                "sessionId": "SES-3402",
                "eventType": "abnormal_api_access",
                "severity": "High",
                "description": "Abnormal API enumeration.",
                "sourceSystem": "Synthetic API GW",
            },
            {
                "eventId": "EVT-SIM-C4",
                "timestamp": "2026-12-28T06:16:00Z",
                "sourceIp": "198.51.100.74",
                "destinationIp": "10.10.8.14",
                "userId": "u_rkumar",
                "deviceId": "DEV-EXT-881",
                "sessionId": "SES-3402",
                "eventType": "suspicious_resource_access",
                "severity": "Critical",
                "description": "Bulk read on restricted Q4_Comp_Ledger.",
                "sourceSystem": "Synthetic File Audit",
            },
        ],
    },
    {
        "id": "sim-unsafe",
        "name": "Unsafe Transformation Rejected",
        "description": "Verifies safety gate blocks transformations touching non-synthetic boundaries.",
        "expectedOutcome": "NO ACTION",
        "expectedSafety": "Rejected",
        "simulatedDecoyResource": None,
        "forceUnsafe": True,
        "events": [
            {
                "eventId": "EVT-SIM-U1",
                "timestamp": "2026-12-28T06:20:00Z",
                "sourceIp": "198.51.100.99",
                "destinationIp": "10.10.1.5",
                "userId": "u_test",
                "deviceId": "DEV-TEST-01",
                "sessionId": "SES-9901",
                "eventType": "suspicious_resource_access",
                "severity": "Critical",
                "description": "Simulated unsafe boundary test event.",
                "sourceSystem": "Synthetic Test Sensor",
            }
        ],
    },
]


class FeedbackController:
    """Bounded adaptive feedback controller: Observe -> Investigate -> Decide -> Validate -> Transform -> Telemetry -> Re-evaluate."""

    def __init__(
        self,
        inv_store: InvestigationStore,
        deception_mgr: DeceptionManager,
        telemetry_svc: TelemetryService,
    ) -> None:
        self.inv_store = inv_store
        self.deception_mgr = deception_mgr
        self.telemetry_svc = telemetry_svc
        self.active: bool = False
        self.stopped_by_user: bool = False
        self.cycle_count: int = 0
        self.max_cycles: int = MAX_ADAPTIVE_CYCLES
        self.termination_reason: Optional[TerminationReason] = None
        self.cycle_history: List[CycleRecord] = []

    def stop(self) -> Dict[str, object]:
        self.active = False
        self.stopped_by_user = True
        self.termination_reason = "USER_STOPPED"
        return self.get_status()

    def get_status(self) -> Dict[str, object]:
        return {
            "active": self.active,
            "cycleCount": self.cycle_count,
            "maxCycles": self.max_cycles,
            "terminationReason": self.termination_reason,
            "history": [c.model_dump() for c in self.cycle_history],
        }

    def run_scenario(self, scenario_id: str, max_cycles: int = MAX_ADAPTIVE_CYCLES) -> Optional[Dict[str, object]]:
        scenario = next((s for s in SCENARIOS if s["id"] == scenario_id), None)
        if not scenario:
            return None

        self.active = True
        self.stopped_by_user = False
        self.cycle_count = 0
        self.max_cycles = min(max_cycles, MAX_ADAPTIVE_CYCLES)
        self.termination_reason = None
        self.cycle_history = []

        raw_events = [SecurityEventInput(**e) for e in scenario["events"]]  # type: ignore[arg-type]
        self.inv_store.ingest_batch(raw_events)
        inv_res = self.inv_store.run_investigation(event_ids=[e.eventId for e in raw_events])
        target_ids = list(inv_res["created"]) + list(inv_res["updated"])
        if not target_ids:
            self.active = False
            self.termination_reason = "NO_NEW_TELEMETRY"
            return {"scenario": scenario, "controller": self.get_status()}

        inc_id = str(target_ids[0])
        force_unsafe = bool(scenario.get("forceUnsafe", False))
        decoy_resource = scenario.get("simulatedDecoyResource")

        while self.active and self.cycle_count < self.max_cycles:
            if self.stopped_by_user:
                self.termination_reason = "USER_STOPPED"
                self.active = False
                break

            self.cycle_count += 1
            inc = self.inv_store.incidents[inc_id]
            susp_before = inc.suspicionScore

            exec_res = self.deception_mgr.execute(
                incident_id=inc_id,
                strategy="LURE" if force_unsafe else None,
                force_unsafe=force_unsafe,
                cycle=self.cycle_count,
                allow_repeat_cycle=(self.cycle_count > 1),
            )
            assert exec_res is not None
            dec = exec_res["decision"]
            snap = exec_res["snapshot"]

            tel_id: Optional[str] = None
            if dec["safetyStatus"] == "Rejected":
                self.cycle_history.append(
                    CycleRecord(
                        cycle=self.cycle_count,
                        timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        incidentId=inc_id,
                        suspicionBefore=susp_before,
                        suspicionAfter=susp_before,
                        selectedStrategy=dec["strategy"],
                        safetyStatus=dec["safetyStatus"],
                        executionStatus=dec["executionStatus"],
                        snapshotId=snap["snapshotId"],
                    )
                )
                self.termination_reason = "SAFETY_VALIDATION_FAILED"
                self.active = False
                break

            if dec["strategy"] == "NO ACTION":
                self.cycle_history.append(
                    CycleRecord(
                        cycle=self.cycle_count,
                        timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        incidentId=inc_id,
                        suspicionBefore=susp_before,
                        suspicionAfter=susp_before,
                        selectedStrategy="NO ACTION",
                        safetyStatus=dec["safetyStatus"],
                        executionStatus=dec["executionStatus"],
                        snapshotId=snap["snapshotId"],
                    )
                )
                self.termination_reason = "NO_ACTION_SELECTED"
                self.active = False
                break

            if decoy_resource:
                tel_res, _err = self.telemetry_svc.simulate_and_merge(
                    incident_id=inc_id,
                    raw_resource_id=str(decoy_resource),
                    decision_id=dec["decisionId"],
                )
                if tel_res:
                    tel_id = tel_res["telemetry"]["telemetryId"]

            susp_after = self.inv_store.incidents[inc_id].suspicionScore
            self.cycle_history.append(
                CycleRecord(
                    cycle=self.cycle_count,
                    timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    incidentId=inc_id,
                    suspicionBefore=susp_before,
                    suspicionAfter=susp_after,
                    selectedStrategy=dec["strategy"],
                    safetyStatus=dec["safetyStatus"],
                    executionStatus=dec["executionStatus"],
                    snapshotId=snap["snapshotId"],
                    telemetryId=tel_id,
                )
            )

            if not decoy_resource:
                self.termination_reason = "NO_NEW_TELEMETRY"
                self.active = False
                break

        if self.active and self.cycle_count >= self.max_cycles:
            self.termination_reason = "MAX_CYCLES_REACHED"
            self.active = False

        return {
            "scenario": scenario,
            "incident": self.inv_store.incidents[inc_id].model_dump(),
            "controller": self.get_status(),
        }
