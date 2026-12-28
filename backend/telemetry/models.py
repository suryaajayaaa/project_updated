"""Pydantic models for synthetic decoy telemetry and Graph A feedback."""

from typing import Literal, Optional
from pydantic import BaseModel, Field
from investigation.models import DeceptionStrategy, EvidenceOrigin


class DecoyTelemetryRecord(BaseModel):
    telemetryId: str
    incidentId: str
    decisionId: Optional[str] = None
    resourceId: str
    sessionId: str
    interactionType: str
    associatedStrategy: DeceptionStrategy
    graphVersion: str
    timestamp: str
    evidenceOrigin: EvidenceOrigin = "Simulated Decoy Telemetry"
    feedbackStatus: Literal["Pending Feedback", "Merged into Graph A"] = "Merged into Graph A"
    detail: str


class TelemetrySimulateRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)
    resource_id: str = Field(..., min_length=1, max_length=128)
    decision_id: Optional[str] = None
    interaction_type: Optional[str] = None
