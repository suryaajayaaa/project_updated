"""Deterministic, rule-based adaptive deception decision engine (not an ML model)."""

from typing import Dict, List
import networkx as nx
from deception.models import DeceptionDecision
from deception.safety import MAX_DECOY_NODES
from investigation.models import DeceptionStrategy, Incident


def evaluate_deception_decision(
    incident: Incident,
    current_graph: nx.MultiDiGraph,
    previous_decisions: List[DeceptionDecision],
) -> Dict[str, object]:
    """Select an eligible synthetic deception strategy using deterministic policy rules."""
    prior_executed = {
        d.strategy
        for d in previous_decisions
        if d.incidentId == incident.id and d.executionStatus == "Simulated"
    }
    has_lure = any(nid.startswith("doc-lure-") for nid in current_graph.nodes)
    doc_01_lured = bool(
        current_graph.has_node("doc-01")
        and current_graph.nodes["doc-01"].get("attributes", {}).get("lured") is True
    )
    node_count = current_graph.number_of_nodes()

    policy_rules: List[str] = [
        f"Suspicion={incident.suspicionScore}/100, Severity={incident.severityClass}, Confidence={incident.evidenceConfidence}",
        f"Graph B nodes={node_count}/{MAX_DECOY_NODES}",
        "Rule-based deterministic policy (not a trained ML model)",
    ]
    supporting = list(incident.alertIds[:6]) or [incident.id]

    strategy: DeceptionStrategy = "NO ACTION"
    reason = ""
    proposed_changes: List[str] = []

    if incident.evidenceConfidence == "Low" or incident.suspicionScore < 40 or incident.severityClass == "Low":
        strategy = "NO ACTION"
        policy_rules.append("Threshold gate: requires suspicion >= 40, severity >= Medium, and confidence >= Medium.")
        reason = (
            "Incident evidence confidence or suspicion score is below the threshold for automated "
            "synthetic deception; retaining baseline topology."
        )
        proposed_changes = ["Retain current Graph B state without modification"]
    elif incident.suspicionScore < 70:
        policy_rules.append("Investigate band (40-69): prefer non-intrusive synthetic lure or metadata update.")
        if not has_lure and "LURE" not in prior_executed and node_count + 1 <= MAX_DECOY_NODES:
            strategy = "LURE"
            reason = "Moderate suspicion (40-69) with Medium/High confidence; introduce synthetic lure document to observe intent."
            proposed_changes = ["Add synthetic lure document node under /archive/finance (dir-01)"]
        elif not doc_01_lured and "MODIFY" not in prior_executed:
            strategy = "MODIFY"
            reason = "Moderate suspicion with existing lure; elevate synthetic watermark metadata on doc-01."
            proposed_changes = ["Update sensitivityLabel and lured attributes on doc-01"]
        else:
            strategy = "NO ACTION"
            reason = "Eligible moderate-band strategies already applied; awaiting additional synthetic telemetry."
            proposed_changes = ["No additional Graph B changes proposed"]
    else:
        policy_rules.append("Evaluate-deception band (70-100): sequence LURE -> DELAY -> REDIRECT -> EXPAND -> MODIFY.")
        if not has_lure and "LURE" not in prior_executed and node_count + 1 <= MAX_DECOY_NODES:
            strategy = "LURE"
            reason = "High suspicion (>=70) with corroborated evidence; deploy synthetic lure document first."
            proposed_changes = ["Add synthetic lure document node under /archive/finance (dir-01)"]
        elif "DELAY" not in prior_executed:
            strategy = "DELAY"
            reason = "High suspicion with active lure; apply simulated responseDelayMs throttling on app-01."
            proposed_changes = ["Increase responseDelayMs attribute on synthetic application app-01"]
        elif "REDIRECT" not in prior_executed:
            strategy = "REDIRECT"
            reason = "High suspicion persists; re-route simulated session edge eb-3 toward isolated decoy server srv-01."
            proposed_changes = ["Redirect simulated edge eb-3 (acc-01) to decoy server srv-01"]
        elif "EXPAND" not in prior_executed and node_count + 2 <= MAX_DECOY_NODES:
            strategy = "EXPAND"
            reason = "High suspicion with room under 40-node cap; expand synthetic database and credential trap."
            proposed_changes = ["Add synthetic fake_database and credential stub connected to srv-01"]
        elif not doc_01_lured and "MODIFY" not in prior_executed:
            strategy = "MODIFY"
            reason = "High suspicion; update synthetic watermark attributes on doc-01."
            proposed_changes = ["Modify sensitivityLabel and lured attributes on doc-01"]
        else:
            strategy = "NO ACTION"
            reason = "All eligible synthetic strategies have been applied for this incident cycle."
            proposed_changes = ["Retain current Graph B state"]

    return {
        "incidentId": incident.id,
        "strategy": strategy,
        "suspicionScore": incident.suspicionScore,
        "confidence": incident.evidenceConfidence,
        "supportingEvidence": supporting,
        "policyRules": policy_rules,
        "explanation": reason,
        "proposedChanges": proposed_changes,
    }
