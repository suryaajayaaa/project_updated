"""Pydantic models for Graph B, adaptive deception decisions, safety checks, and snapshots."""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field
from investigation.models import ConfidenceLevel, DeceptionStrategy

GraphBNodeType = Literal[
    "employee",
    "fake_account",
    "credential",
    "decoy_server",
    "fake_database",
    "application",
    "decoy_device",
    "fake_document",
    "directory",
    "network_service",
]

SafetyStatus = Literal["Passed", "Rejected", "Skipped"]
ExecutionStatus = Literal["Simulated", "Blocked", "No Action"]


class GraphBNode(BaseModel):
    id: str
    label: str
    type: GraphBNodeType
    x: float
    y: float
    highlight: Literal["added", "modified", "decoy", "critical", "normal"] = "normal"
    attributes: Dict[str, Any] = Field(default_factory=dict)


class GraphBEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    highlight: Literal["added", "modified", "redirected", "normal"] = "normal"
    attributes: Optional[Dict[str, Any]] = None


class GraphBData(BaseModel):
    nodes: List[GraphBNode]
    edges: List[GraphBEdge]


class AttributeChange(BaseModel):
    nodeId: str
    attribute: str
    before: str
    after: str


class GraphSnapshot(BaseModel):
    snapshotId: str
    label: str
    timestamp: str
    strategy: Literal["BASELINE", "LURE", "DELAY", "REDIRECT", "EXPAND", "MODIFY", "NO ACTION"]
    incidentId: str
    graph: GraphBData
    addedNodeIds: List[str] = Field(default_factory=list)
    modifiedNodeIds: List[str] = Field(default_factory=list)
    changedEdgeIds: List[str] = Field(default_factory=list)
    removedNodeIds: List[str] = Field(default_factory=list)
    removedEdgeIds: List[str] = Field(default_factory=list)
    attributeChanges: List[AttributeChange] = Field(default_factory=list)
    beforeSnapshotId: Optional[str] = None
    decisionId: Optional[str] = None
    beforeNodeCount: Optional[int] = None
    afterNodeCount: Optional[int] = None
    beforeEdgeCount: Optional[int] = None
    afterEdgeCount: Optional[int] = None
    nodeDelta: int = 0
    edgeDelta: int = 0
    summary: str


class SafetyCheck(BaseModel):
    rule: str
    passed: bool
    detail: str


class DeceptionDecision(BaseModel):
    decisionId: str
    incidentId: str
    strategy: DeceptionStrategy
    suspicionScore: int
    confidence: ConfidenceLevel
    supportingEvidence: List[str]
    policyRules: List[str] = Field(default_factory=list)
    explanation: str
    proposedChanges: List[str]
    actualChanges: List[str] = Field(default_factory=list)
    safetyStatus: SafetyStatus
    safetyChecks: List[SafetyCheck]
    executionStatus: ExecutionStatus
    timestamp: str
    snapshotId: Optional[str] = None
    beforeSnapshotId: Optional[str] = None
    cycle: int = 1


class DeceptionEvaluateRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)


class DeceptionExecuteRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)
    strategy: Optional[DeceptionStrategy] = None
    force_unsafe: bool = False
    cycle: int = Field(default=1, ge=1, le=100)
    allow_repeat_cycle: bool = False
