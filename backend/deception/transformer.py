"""Atomic Graph B transformation strategies with rollback and snapshot diffing."""

import copy
from datetime import datetime, timezone
from typing import Dict, List, Tuple
import networkx as nx
from deception.graph_b import graph_b_to_payload
from deception.models import (
    AttributeChange,
    DeceptionDecision,
    GraphSnapshot,
    SafetyCheck,
)
from deception.safety import (
    validate_post_transformation,
    validate_pre_transformation,
)
from investigation.models import DeceptionStrategy, Incident


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _reset_highlights(g: nx.MultiDiGraph) -> None:
    for _nid, data in g.nodes(data=True):
        data["highlight"] = "normal"
    for _u, _v, _k, data in g.edges(keys=True, data=True):
        data["highlight"] = "normal"


def apply_atomic_transformation(
    current_graph: nx.MultiDiGraph,
    before_snapshot: GraphSnapshot,
    incident: Incident,
    strategy: DeceptionStrategy,
    decision_id: str,
    next_snapshot_id: str,
    previous_decisions: List[DeceptionDecision],
    cycle: int = 1,
    allow_repeat_cycle: bool = False,
    force_unsafe: bool = False,
    selection_reason: str = "",
    policy_rules: List[str] | None = None,
) -> Tuple[nx.MultiDiGraph, GraphSnapshot, DeceptionDecision]:
    """Apply a synthetic strategy atomically to a copy of Graph B; rollback on failure."""
    now = _utc_now()
    supporting = list(incident.alertIds[:6]) or [incident.id]

    pre_ok, pre_checks = validate_pre_transformation(
        graph=current_graph,
        strategy=strategy,
        incident=incident,
        previous_decisions=previous_decisions,
        cycle=cycle,
        allow_repeat_cycle=allow_repeat_cycle,
        force_unsafe=force_unsafe,
    )

    if not pre_ok or strategy == "NO ACTION":
        is_rejected = not pre_ok
        reason = (
            selection_reason
            or (
                "Transformation blocked by pre-execution safety validation."
                if is_rejected
                else "No Graph B transformation executed; retaining current topology."
            )
        )
        snap = GraphSnapshot(
            snapshotId=next_snapshot_id,
            label=(
                f"Safety Gate Rejected ({strategy})"
                if is_rejected
                else f"No Action Retained ({incident.id})"
            ),
            timestamp=now,
            strategy="NO ACTION",
            incidentId=incident.id,
            graph=graph_b_to_payload(current_graph),
            beforeSnapshotId=before_snapshot.snapshotId,
            decisionId=decision_id,
            beforeNodeCount=current_graph.number_of_nodes(),
            afterNodeCount=current_graph.number_of_nodes(),
            beforeEdgeCount=current_graph.number_of_edges(),
            afterEdgeCount=current_graph.number_of_edges(),
            nodeDelta=0,
            edgeDelta=0,
            summary=reason,
        )
        dec = DeceptionDecision(
            decisionId=decision_id,
            incidentId=incident.id,
            strategy="NO ACTION" if is_rejected else strategy,
            suspicionScore=incident.suspicionScore,
            confidence=incident.evidenceConfidence,
            supportingEvidence=supporting,
            policyRules=policy_rules or [],
            explanation=reason,
            proposedChanges=["No Graph B transformation executed"],
            actualChanges=[],
            safetyStatus="Rejected" if is_rejected else "Skipped",
            safetyChecks=pre_checks,
            executionStatus="Blocked" if is_rejected else "No Action",
            timestamp=now,
            snapshotId=next_snapshot_id,
            beforeSnapshotId=before_snapshot.snapshotId,
            cycle=cycle,
        )
        return current_graph, snap, dec

    # Work on an isolated deep copy for atomic execution
    temp_graph = copy.deepcopy(current_graph)
    _reset_highlights(temp_graph)

    added_node_ids: List[str] = []
    modified_node_ids: List[str] = []
    changed_edge_ids: List[str] = []
    attribute_changes: List[AttributeChange] = []
    proposed_changes: List[str] = []
    actual_changes: List[str] = []
    suffix = next_snapshot_id.lower().replace("snap-", "")

    if strategy == "LURE":
        new_id = f"doc-lure-{suffix}"
        edge_id = f"e-lure-{suffix}"
        temp_graph.add_node(
            new_id,
            label=f"Lure Doc: Board_Key_Stub_{suffix}.pdf",
            type="fake_document",
            x=0.58,
            y=0.10,
            highlight="added",
            attributes={
                "watermark": f"ADM-LURE-{suffix}",
                "realData": False,
                "strategy": "LURE",
                "synthetic": True,
            },
        )
        temp_graph.add_edge(
            "dir-01",
            new_id,
            key=edge_id,
            id=edge_id,
            label="hosts_lure_resource",
            highlight="added",
            attributes={"synthetic": True},
        )
        added_node_ids.append(new_id)
        changed_edge_ids.append(edge_id)
        proposed_changes.append(f"Add synthetic lure node {new_id} under dir-01")
        actual_changes.append(f"Added {new_id} and edge {edge_id} (dir-01 -> {new_id})")
        explanation = selection_reason or (
            "Introduced a synthetic watermarked lure document under /archive/finance to observe exploration safely."
        )

    elif strategy == "DELAY":
        target_id = "app-01"
        attrs = temp_graph.nodes[target_id]["attributes"]
        prev_delay = int(attrs.get("responseDelayMs", 120))
        next_delay = prev_delay + 1850
        attrs["responseDelayMs"] = next_delay
        attrs["throttledBySimulation"] = True
        temp_graph.nodes[target_id]["highlight"] = "modified"
        modified_node_ids.append(target_id)
        attribute_changes.append(
            AttributeChange(
                nodeId=target_id,
                attribute="responseDelayMs",
                before=f"{prev_delay}ms",
                after=f"{next_delay}ms",
            )
        )
        proposed_changes.append(f"Increase simulated responseDelayMs on {target_id} to {next_delay}ms")
        actual_changes.append(f"Updated {target_id}.responseDelayMs: {prev_delay}ms -> {next_delay}ms")
        explanation = selection_reason or (
            "Updated synthetic responseDelayMs property on app-01 without introducing real network latency."
        )

    elif strategy == "REDIRECT":
        # Redirect simulated session edge eb-3 (acc-01 -> app-01) toward decoy server srv-01
        redirected = False
        for u, v, k, data in list(temp_graph.edges(keys=True, data=True)):
            if data.get("id") == "eb-3":
                temp_graph.remove_edge(u, v, key=k)
                temp_graph.add_edge(
                    "acc-01",
                    "srv-01",
                    key="eb-3",
                    id="eb-3",
                    label="redirected_to_decoy_sim",
                    highlight="redirected",
                    attributes={"synthetic": True, "redirectedFrom": v},
                )
                changed_edge_ids.append("eb-3")
                redirected = True
                break
        if not redirected:
            e_id = f"e-redir-{suffix}"
            temp_graph.add_edge(
                "acc-01",
                "srv-01",
                key=e_id,
                id=e_id,
                label="redirected_to_decoy_sim",
                highlight="redirected",
                attributes={"synthetic": True},
            )
            changed_edge_ids.append(e_id)
        temp_graph.nodes["srv-01"]["highlight"] = "modified"
        modified_node_ids.append("srv-01")
        proposed_changes.append("Re-route simulated session edge eb-3 from acc-01 toward decoy srv-01")
        actual_changes.append("Redirected simulated edge eb-3 -> srv-01 (redirected_to_decoy_sim)")
        explanation = selection_reason or (
            "Modified simulated session relationship in Graph B to point toward isolated decoy server srv-01."
        )

    elif strategy == "EXPAND":
        db_id = f"db-exp-{suffix}"
        cred_id = f"cred-exp-{suffix}"
        e1 = f"e-exp1-{suffix}"
        e2 = f"e-exp2-{suffix}"
        temp_graph.add_node(
            db_id,
            label=f"Fake DB: legacy_audit_{suffix}",
            type="fake_database",
            x=0.88,
            y=0.90,
            highlight="added",
            attributes={"records": "synthetic-only", "strategy": "EXPAND", "synthetic": True},
        )
        temp_graph.add_node(
            cred_id,
            label=f"Synthetic Cred: Backup_Token_{suffix}",
            type="credential",
            x=0.64,
            y=0.90,
            highlight="added",
            attributes={"scope": "decoy-only", "strategy": "EXPAND", "synthetic": True},
        )
        temp_graph.add_edge(
            "srv-01",
            db_id,
            key=e1,
            id=e1,
            label="mirrors_synthetic_db",
            highlight="added",
            attributes={"synthetic": True},
        )
        temp_graph.add_edge(
            cred_id,
            db_id,
            key=e2,
            id=e2,
            label="grants_decoy_access",
            highlight="added",
            attributes={"synthetic": True},
        )
        added_node_ids.extend([db_id, cred_id])
        changed_edge_ids.extend([e1, e2])
        proposed_changes.append(f"Add {db_id} and {cred_id} connected to srv-01")
        actual_changes.append(f"Added nodes {db_id}, {cred_id} and edges {e1}, {e2}")
        explanation = selection_reason or (
            "Expanded synthetic Graph B topology with an isolated fake database and credential stub."
        )

    else:  # MODIFY
        target_id = "doc-01"
        attrs = temp_graph.nodes[target_id]["attributes"]
        prev_label = str(attrs.get("sensitivityLabel", "Internal (Synthetic)"))
        prev_lured = str(attrs.get("lured", False)).lower()
        next_label = f"Restricted Executive Draft (Watermark ADM-{suffix})"
        attrs["sensitivityLabel"] = next_label
        attrs["lured"] = True
        temp_graph.nodes[target_id]["highlight"] = "modified"
        modified_node_ids.append(target_id)
        attribute_changes.extend(
            [
                AttributeChange(
                    nodeId=target_id,
                    attribute="sensitivityLabel",
                    before=prev_label,
                    after=next_label,
                ),
                AttributeChange(
                    nodeId=target_id,
                    attribute="lured",
                    before=prev_lured,
                    after="true",
                ),
            ]
        )
        proposed_changes.append(f"Update sensitivityLabel and lured attributes on {target_id}")
        actual_changes.append(f"Modified {target_id}: sensitivityLabel -> '{next_label}', lured -> true")
        explanation = selection_reason or (
            "Updated permitted metadata attributes on existing synthetic document node doc-01."
        )

    # Post-transformation validation before committing
    post_ok, post_checks = validate_post_transformation(temp_graph)
    all_checks: List[SafetyCheck] = [*pre_checks, *post_checks]

    if not post_ok:
        # Rollback: discard temp_graph and preserve current_graph
        rollback_msg = "Post-transformation validation failed; rolled back to previous Graph B state."
        snap = GraphSnapshot(
            snapshotId=next_snapshot_id,
            label=f"Rollback ({strategy} Failed Validation)",
            timestamp=now,
            strategy="NO ACTION",
            incidentId=incident.id,
            graph=graph_b_to_payload(current_graph),
            beforeSnapshotId=before_snapshot.snapshotId,
            decisionId=decision_id,
            beforeNodeCount=current_graph.number_of_nodes(),
            afterNodeCount=current_graph.number_of_nodes(),
            beforeEdgeCount=current_graph.number_of_edges(),
            afterEdgeCount=current_graph.number_of_edges(),
            nodeDelta=0,
            edgeDelta=0,
            summary=rollback_msg,
        )
        dec = DeceptionDecision(
            decisionId=decision_id,
            incidentId=incident.id,
            strategy="NO ACTION",
            suspicionScore=incident.suspicionScore,
            confidence=incident.evidenceConfidence,
            supportingEvidence=supporting,
            policyRules=policy_rules or [],
            explanation=rollback_msg,
            proposedChanges=proposed_changes,
            actualChanges=[],
            safetyStatus="Rejected",
            safetyChecks=all_checks,
            executionStatus="Blocked",
            timestamp=now,
            snapshotId=next_snapshot_id,
            beforeSnapshotId=before_snapshot.snapshotId,
            cycle=cycle,
        )
        return current_graph, snap, dec

    before_nodes = current_graph.number_of_nodes()
    before_edges = current_graph.number_of_edges()
    after_nodes = temp_graph.number_of_nodes()
    after_edges = temp_graph.number_of_edges()

    snap = GraphSnapshot(
        snapshotId=next_snapshot_id,
        label=f"Post-{strategy} Transformation ({incident.id})",
        timestamp=now,
        strategy=strategy,
        incidentId=incident.id,
        graph=graph_b_to_payload(temp_graph),
        addedNodeIds=added_node_ids,
        modifiedNodeIds=modified_node_ids,
        changedEdgeIds=changed_edge_ids,
        attributeChanges=attribute_changes,
        beforeSnapshotId=before_snapshot.snapshotId,
        decisionId=decision_id,
        beforeNodeCount=before_nodes,
        afterNodeCount=after_nodes,
        beforeEdgeCount=before_edges,
        afterEdgeCount=after_edges,
        nodeDelta=after_nodes - before_nodes,
        edgeDelta=after_edges - before_edges,
        summary=explanation,
    )
    dec = DeceptionDecision(
        decisionId=decision_id,
        incidentId=incident.id,
        strategy=strategy,
        suspicionScore=incident.suspicionScore,
        confidence=incident.evidenceConfidence,
        supportingEvidence=supporting,
        policyRules=policy_rules or [],
        explanation=explanation,
        proposedChanges=proposed_changes,
        actualChanges=actual_changes,
        safetyStatus="Passed",
        safetyChecks=all_checks,
        executionStatus="Simulated",
        timestamp=now,
        snapshotId=next_snapshot_id,
        beforeSnapshotId=before_snapshot.snapshotId,
        cycle=cycle,
    )
    return temp_graph, snap, dec
