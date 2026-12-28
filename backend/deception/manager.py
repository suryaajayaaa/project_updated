"""In-memory manager for Graph B, deception decisions, snapshots, and audit logging."""

from datetime import datetime, timezone
from typing import Dict, List, Optional
import networkx as nx
from deception.decision_engine import evaluate_deception_decision
from deception.graph_b import create_baseline_graph_b, graph_b_to_payload
from deception.models import DeceptionDecision, GraphBData, GraphSnapshot
from deception.transformer import apply_atomic_transformation
from investigation.engine import InvestigationStore
from investigation.models import DeceptionStrategy


class DeceptionManager:
    """Manages synthetic Graph B state, snapshots, and explainable deception decisions."""

    def __init__(self, inv_store: InvestigationStore) -> None:
        self.inv_store = inv_store
        self.graph_b: nx.MultiDiGraph = create_baseline_graph_b()
        baseline_payload = graph_b_to_payload(self.graph_b)
        self.snapshots: List[GraphSnapshot] = [
            GraphSnapshot(
                snapshotId="SNAP-001",
                label="Baseline Synthetic Environment",
                timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                strategy="BASELINE",
                incidentId="SYSTEM",
                graph=baseline_payload,
                beforeNodeCount=len(baseline_payload.nodes),
                afterNodeCount=len(baseline_payload.nodes),
                beforeEdgeCount=len(baseline_payload.edges),
                afterEdgeCount=len(baseline_payload.edges),
                nodeDelta=0,
                edgeDelta=0,
                summary="Initial isolated synthetic organizational environment (10 nodes, 9 relationships).",
            )
        ]
        self.decisions: List[DeceptionDecision] = []
        self._decision_seq = 0

    def get_current_graph(self) -> GraphBData:
        return graph_b_to_payload(self.graph_b)

    def evaluate(self, incident_id: str) -> Optional[Dict[str, object]]:
        inc = self.inv_store.incidents.get(incident_id)
        if not inc:
            return None
        return evaluate_deception_decision(inc, self.graph_b, self.decisions)

    def execute(
        self,
        incident_id: str,
        strategy: Optional[DeceptionStrategy] = None,
        force_unsafe: bool = False,
        cycle: int = 1,
        allow_repeat_cycle: bool = False,
    ) -> Optional[Dict[str, object]]:
        inc = self.inv_store.incidents.get(incident_id)
        if not inc:
            return None

        eval_result = evaluate_deception_decision(inc, self.graph_b, self.decisions)
        chosen_strategy: DeceptionStrategy = strategy or eval_result["strategy"]  # type: ignore[assignment]
        reason = str(eval_result["explanation"]) if strategy is None else ""
        policy_rules = list(eval_result["policyRules"])  # type: ignore[arg-type]

        self._decision_seq += 1
        decision_id = f"DEC-{self._decision_seq:04d}"
        next_snap_id = f"SNAP-{len(self.snapshots) + 1:03d}"
        before_snap = self.snapshots[-1]

        new_graph, new_snap, decision = apply_atomic_transformation(
            current_graph=self.graph_b,
            before_snapshot=before_snap,
            incident=inc,
            strategy=chosen_strategy,
            decision_id=decision_id,
            next_snapshot_id=next_snap_id,
            previous_decisions=self.decisions,
            cycle=cycle,
            allow_repeat_cycle=allow_repeat_cycle,
            force_unsafe=force_unsafe,
            selection_reason=reason,
            policy_rules=policy_rules,
        )

        self.graph_b = new_graph
        self.snapshots.append(new_snap)
        self.decisions.insert(0, decision)

        if decision.executionStatus == "Simulated":
            self.inv_store.incidents[inc.id] = inc.model_copy(
                update={
                    "selectedStrategy": decision.strategy,
                    "updatedAt": decision.timestamp,
                }
            )

        audit_status = (
            "Warning"
            if decision.safetyStatus == "Rejected"
            else "Success"
            if decision.executionStatus == "Simulated"
            else "Info"
        )
        self.inv_store._record_audit(
            "Safety Validation" if decision.safetyStatus == "Rejected" else "Graph Transformation",
            f"{decision.strategy} on {inc.id} (cycle {cycle}) — Safety: {decision.safetyStatus}, Execution: {decision.executionStatus}.",
            audit_status,
        )

        return {
            "snapshot": new_snap.model_dump(),
            "decision": decision.model_dump(),
        }
