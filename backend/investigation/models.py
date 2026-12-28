"""Pydantic models for the ADM Python Investigation Engine (matching src/types/adm.ts)."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

EventType = Literal[
    "authentication_activity",
    "failed_login",
    "unfamiliar_login",
    "network_activity",
    "application_activity",
    "abnormal_api_access",
    "suspicious_resource_access",
    "decoy_interaction",
]

SeverityLevel = Literal["Low", "Medium", "High", "Critical"]
IncidentStatus = Literal["Open", "Investigating", "Contained", "Closed"]
ConfidenceLevel = Literal["Low", "Medium", "High"]
EvidenceOrigin = Literal[
    "Observed Synthetic",
    "Inferred Conclusion",
    "Simulated Decoy Telemetry",
]
DeceptionStrategy = Literal[
    "LURE", "DELAY", "REDIRECT", "EXPAND", "MODIFY", "NO ACTION"
]
GraphANodeType = Literal[
    "incident",
    "alert",
    "event",
    "user",
    "ip",
    "device",
    "session",
    "application",
    "process",
    "server",
    "resource",
    "indicator",
]


class SecurityEventInput(BaseModel):
    eventId: str = Field(..., min_length=1, max_length=64)
    timestamp: str = Field(..., min_length=1)
    sourceIp: str = Field(..., min_length=1, max_length=64)
    destinationIp: str = Field(..., min_length=1, max_length=64)
    userId: str = Field(..., min_length=1, max_length=64)
    deviceId: str = Field(..., min_length=1, max_length=64)
    sessionId: str = Field(..., min_length=1, max_length=64)
    eventType: EventType
    severity: SeverityLevel
    description: str = Field(..., min_length=1, max_length=500)
    sourceSystem: str = Field(..., min_length=1, max_length=128)
    evidenceOrigin: EvidenceOrigin = "Observed Synthetic"
    isDuplicate: Optional[bool] = False
    incidentId: Optional[str] = None

    @field_validator(
        "eventId",
        "sourceIp",
        "destinationIp",
        "userId",
        "deviceId",
        "sessionId",
        "description",
        "sourceSystem",
        mode="before",
    )
    @classmethod
    def strip_non_empty(cls, v: Any) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("Field must be a non-empty string")
        return v.strip()

    @field_validator("timestamp")
    @classmethod
    def validate_iso_timestamp(cls, v: str) -> str:
        cleaned = v.strip()
        iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        try:
            datetime.fromisoformat(iso)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {v}") from exc
        return cleaned


class SecurityEvent(SecurityEventInput):
    isDuplicate: bool = False


class EventsUploadRequest(BaseModel):
    events: List[SecurityEventInput] = Field(..., min_length=1)


class InvestigationRunRequest(BaseModel):
    event_ids: List[str] = Field(default_factory=list)
    correlation_window_minutes: int = Field(default=30, ge=1, le=1440)


class SuspicionFactor(BaseModel):
    id: str
    label: str
    weight: int
    triggered: bool
    evidenceCount: int
    reason: str


class SocSuspicionResult(BaseModel):
    score: int
    band: Literal["Monitor", "Investigate", "Evaluate deception"]
    factors: List[SuspicionFactor]
    disclaimer: str = (
        "Experimental rule-based SOC suspicion score for synthetic demonstration; "
        "not a calibrated attack probability."
    )


class AttackStep(BaseModel):
    step: int
    timestamp: str
    label: str
    detail: str
    origin: EvidenceOrigin


class Incident(BaseModel):
    id: str
    title: str
    status: IncidentStatus
    createdAt: str
    updatedAt: str
    alertIds: List[str]
    affectedUsers: List[str]
    affectedDevices: List[str]
    relatedIps: List[str]
    relatedSessions: List[str]
    correlationReasons: List[str]
    severityScore: int
    severityClass: SeverityLevel
    suspicionScore: int
    suspicionFactors: List[SuspicionFactor]
    evidenceConfidence: ConfidenceLevel
    confidenceReason: str
    attackSequence: List[AttackStep]
    threatIndicators: List[str]
    recommendations: List[str]
    analystNotes: str = ""
    selectedStrategy: DeceptionStrategy = "NO ACTION"


class GraphNode(BaseModel):
    id: str
    label: str
    type: GraphANodeType
    x: float
    y: float
    highlight: Literal["added", "modified", "decoy", "critical", "normal"] = "normal"
    attributes: Dict[str, Any] = Field(default_factory=dict)
    origin: Optional[EvidenceOrigin] = None


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    highlight: Literal["added", "modified", "redirected", "normal"] = "normal"
    attributes: Optional[Dict[str, Any]] = None


class GraphData(BaseModel):
    nodes: List[GraphNode]
    edges: List[GraphEdge]


class TimelineItem(BaseModel):
    id: str
    incidentId: str
    timestamp: str
    stage: str
    title: str
    detail: str
    origin: EvidenceOrigin
    severity: Optional[SeverityLevel] = None


class AuditLog(BaseModel):
    logId: str
    timestamp: str
    category: str
    description: str
    status: Literal["Success", "Warning", "Error", "Info"]
