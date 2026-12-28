"""NetworkX-based Graph A (Security Investigation Graph) builder."""

import math
from typing import Dict, List, Tuple
import networkx as nx
from investigation.models import (
    EvidenceOrigin,
    GraphANodeType,
    GraphData,
    GraphEdge,
    GraphNode,
    Incident,
    SecurityEvent,
)


def build_graph_a(incident: Incident, events: List[SecurityEvent]) -> GraphData:
    """Construct Graph A using NetworkX MultiDiGraph, preserving distinct edge labels while preventing duplicates."""
    g = nx.MultiDiGraph()

    inc_node_id = f"inc-{incident.id}"
    inc_highlight = (
        "critical"
        if incident.severityClass == "Critical"
        else "modified"
        if incident.severityClass == "High"
        else "normal"
    )
    g.add_node(
        inc_node_id,
        label=incident.id,
        type="incident",
        x=0.5,
        y=0.5,
        highlight=inc_highlight,
        origin="Inferred Conclusion",
        attributes={
            "severity": f"{incident.severityClass} ({incident.severityScore})",
            "suspicion": f"{incident.suspicionScore}/100",
            "status": incident.status,
            "confidence": incident.evidenceConfidence,
        },
    )

    def ensure_node(
        node_id: str,
        label: str,
        node_type: GraphANodeType,
        x: float,
        y: float,
        attributes: Dict[str, object],
        origin: EvidenceOrigin,
        highlight: str = "normal",
    ) -> None:
        if g.has_node(node_id):
            return
        g.add_node(
            node_id,
            label=label,
            type=node_type,
            x=round(max(0.06, min(0.94, x)), 4),
            y=round(max(0.06, min(0.94, y)), 4),
            highlight=highlight,
            origin=origin,
            attributes=attributes,
        )

    edge_keys: Dict[Tuple[str, str, str], str] = {}

    def ensure_edge(
        edge_id: str,
        source: str,
        target: str,
        label: str,
        highlight: str = "normal",
        attributes: Dict[str, object] | None = None,
    ) -> None:
        key = (source, target, label)
        if key in edge_keys:
            return
        edge_keys[key] = edge_id
        g.add_edge(
            source,
            target,
            id=edge_id,
            label=label,
            highlight=highlight,
            attributes=attributes or {},
        )

    # Deduplicate events by eventId while preserving chronological order
    seen_ev_ids = set()
    unique_events: List[SecurityEvent] = []
    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.isDuplicate or ev.eventId in seen_ev_ids:
            continue
        seen_ev_ids.add(ev.eventId)
        unique_events.append(ev)

    total_ev = max(1, min(len(unique_events), 10))
    for idx, ev in enumerate(unique_events[:10]):
        angle = (idx / total_ev) * math.pi * 2
        ex = 0.5 + math.cos(angle) * 0.30
        ey = 0.5 + math.sin(angle) * 0.30
        ev_node_id = f"ev-{ev.eventId}"
        ev_type: GraphANodeType = "event" if ev.eventType == "decoy_interaction" else "alert"
        ev_highlight = (
            "decoy"
            if ev.eventType == "decoy_interaction"
            else "critical"
            if ev.severity == "Critical"
            else "normal"
        )

        ensure_node(
            ev_node_id,
            f"{ev.eventId}: {ev.eventType.replace('_', ' ')}",
            ev_type,
            ex,
            ey,
            {
                "eventId": ev.eventId,
                "severity": ev.severity,
                "source": ev.sourceSystem,
                "timestamp": ev.timestamp,
            },
            ev.evidenceOrigin,
            ev_highlight,
        )
        ensure_edge(
            f"ed-inc-{ev.eventId}",
            ev_node_id,
            inc_node_id,
            "interacted_with_decoy" if ev.eventType == "decoy_interaction" else "associated_with_incident",
            highlight="added" if ev.eventType == "decoy_interaction" else "normal",
            attributes={"supportingEventId": ev.eventId, "origin": ev.evidenceOrigin},
        )

        user_node_id = f"u-{ev.userId}"
        ensure_node(
            user_node_id,
            f"User: {ev.userId}",
            "user",
            0.12,
            0.72,
            {"account": ev.userId, "supportingEventId": ev.eventId},
            "Observed Synthetic",
        )
        ensure_edge(
            f"ed-u-{ev.eventId}-{ev.userId}",
            user_node_id,
            ev_node_id,
            "belongs_to_user",
            attributes={"supportingEventId": ev.eventId},
        )

        ip_node_id = f"ip-{ev.sourceIp}"
        ensure_node(
            ip_node_id,
            f"IP: {ev.sourceIp}",
            "ip",
            0.12,
            0.26,
            {
                "ip": ev.sourceIp,
                "external": not ev.sourceIp.startswith("10."),
                "supportingEventId": ev.eventId,
            },
            "Observed Synthetic",
        )
        ensure_edge(
            f"ed-ip-{ev.eventId}-{ev.sourceIp}",
            ip_node_id,
            ev_node_id,
            "triggered_alert",
            attributes={"supportingEventId": ev.eventId},
        )

        dev_node_id = f"dev-{ev.deviceId}"
        ensure_node(
            dev_node_id,
            f"Device: {ev.deviceId}",
            "device",
            0.88,
            0.72,
            {"deviceId": ev.deviceId, "supportingEventId": ev.eventId},
            "Observed Synthetic",
        )
        ensure_edge(
            f"ed-dev-{ev.userId}-{ev.deviceId}",
            user_node_id,
            dev_node_id,
            "used_device",
            attributes={"supportingEventId": ev.eventId},
        )

        ses_node_id = f"ses-{ev.sessionId}"
        ensure_node(
            ses_node_id,
            f"Session: {ev.sessionId}",
            "session",
            0.88,
            0.26,
            {"sessionId": ev.sessionId, "supportingEventId": ev.eventId},
            "Observed Synthetic",
        )
        ensure_edge(
            f"ed-ses-{ev.eventId}-{ev.sessionId}",
            ses_node_id,
            ev_node_id,
            "in_session",
            attributes={"supportingEventId": ev.eventId},
        )

        if ev.eventType in ("suspicious_resource_access", "decoy_interaction", "abnormal_api_access"):
            res_node_id = f"res-{ev.destinationIp}"
            res_origin: EvidenceOrigin = (
                "Simulated Decoy Telemetry"
                if ev.eventType == "decoy_interaction"
                else "Observed Synthetic"
            )
            ensure_node(
                res_node_id,
                f"Resource: {ev.destinationIp}",
                "resource",
                0.5,
                0.10,
                {
                    "destinationIp": ev.destinationIp,
                    "decoy": ev.eventType == "decoy_interaction",
                    "supportingEventId": ev.eventId,
                },
                res_origin,
                "decoy" if ev.eventType == "decoy_interaction" else "normal",
            )
            ensure_edge(
                f"ed-res-{ev.eventId}-{ev.destinationIp}",
                ev_node_id,
                res_node_id,
                "accessed_resource",
                highlight="added" if ev.eventType == "decoy_interaction" else "normal",
                attributes={"supportingEventId": ev.eventId},
            )

    nodes = [
        GraphNode(
            id=node_id,
            label=data["label"],
            type=data["type"],
            x=data["x"],
            y=data["y"],
            highlight=data["highlight"],
            attributes=data["attributes"],
            origin=data["origin"],
        )
        for node_id, data in g.nodes(data=True)
    ]

    edges = [
        GraphEdge(
            id=data["id"],
            source=src,
            target=dst,
            label=data["label"],
            highlight=data["highlight"],
            attributes=data.get("attributes"),
        )
        for src, dst, _key, data in g.edges(keys=True, data=True)
    ]

    return GraphData(nodes=nodes, edges=edges)
