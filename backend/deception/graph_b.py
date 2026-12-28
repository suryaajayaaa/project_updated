"""NetworkX-based Graph B (Synthetic Deception Environment) builder."""

from typing import List, Tuple
import networkx as nx
from deception.models import GraphBData, GraphBEdge, GraphBNode

BASELINE_NODES: List[Tuple[str, str, str, float, float, dict]] = [
    ("emp-01", "Synthetic Emp: R. Verma", "employee", 0.1, 0.78, {"department": "Finance", "accessTier": "Standard", "synthetic": True}),
    ("acc-01", "Fake Acct: fin_auditor_ro", "fake_account", 0.28, 0.78, {"privileged": False, "mfaSimulated": True, "synthetic": True}),
    ("cred-01", "Synthetic Cred: API Token Stub", "credential", 0.28, 0.5, {"scope": "read-only-decoy", "rotated": "2026-12-01", "synthetic": True}),
    ("app-01", "Synthetic App: Finance Portal", "application", 0.5, 0.65, {"responseDelayMs": 120, "exposed": "internal", "synthetic": True}),
    ("srv-01", "Decoy Server: fin-app-decoy-01", "decoy_server", 0.72, 0.75, {"vlan": "isolated-99", "responseDelayMs": 140, "status": "Active Decoy", "synthetic": True}),
    ("db-01", "Fake DB: payroll_mirror_sim", "fake_database", 0.9, 0.68, {"records": "synthetic-only", "encrypted": True, "synthetic": True}),
    ("dev-01", "Decoy Device: WS-DECOY-04", "decoy_device", 0.12, 0.3, {"os": "Simulated Linux", "sensor": "enabled", "synthetic": True}),
    ("dir-01", "Synthetic Dir: /archive/finance", "directory", 0.52, 0.28, {"sensitivityLabel": "High (Synthetic)", "files": 14, "synthetic": True}),
    ("doc-01", "Fake Doc: Q3_Budget_Draft.xlsx", "fake_document", 0.72, 0.26, {"watermark": "ADM-SYN-01", "lured": False, "synthetic": True}),
    ("net-01", "Synthetic NetSvc: decoy-proxy", "network_service", 0.88, 0.3, {"protocol": "HTTPS", "responseDelayMs": 85, "isolated": True, "synthetic": True}),
]

BASELINE_EDGES: List[Tuple[str, str, str, str]] = [
    ("eb-1", "emp-01", "acc-01", "owns_fake_account"),
    ("eb-2", "acc-01", "cred-01", "uses_synthetic_cred"),
    ("eb-3", "acc-01", "app-01", "authenticates_to"),
    ("eb-4", "app-01", "srv-01", "routes_simulation_to"),
    ("eb-5", "srv-01", "db-01", "queries_fake_db"),
    ("eb-6", "dev-01", "app-01", "connects_via_sim"),
    ("eb-7", "app-01", "dir-01", "indexes_directory"),
    ("eb-8", "dir-01", "doc-01", "contains_fake_doc"),
    ("eb-9", "srv-01", "net-01", "exposed_on_isolated_svc"),
]

BASELINE_NODE_IDS = frozenset(n[0] for n in BASELINE_NODES)
BASELINE_EDGE_IDS = frozenset(e[0] for e in BASELINE_EDGES)


def create_baseline_graph_b() -> nx.MultiDiGraph:
    """Create the initial 10-node, 9-edge synthetic Graph B in NetworkX."""
    g = nx.MultiDiGraph()
    for node_id, label, node_type, x, y, attrs in BASELINE_NODES:
        g.add_node(
            node_id,
            label=label,
            type=node_type,
            x=x,
            y=y,
            highlight="normal",
            attributes=dict(attrs),
        )
    for edge_id, src, dst, label in BASELINE_EDGES:
        g.add_edge(
            src,
            dst,
            key=edge_id,
            id=edge_id,
            label=label,
            highlight="normal",
            attributes={"synthetic": True},
        )
    return g


def graph_b_to_payload(g: nx.MultiDiGraph) -> GraphBData:
    """Serialize a NetworkX MultiDiGraph into frontend-compatible GraphBData."""
    nodes = [
        GraphBNode(
            id=node_id,
            label=data["label"],
            type=data["type"],
            x=data["x"],
            y=data["y"],
            highlight=data.get("highlight", "normal"),
            attributes=dict(data.get("attributes", {})),
        )
        for node_id, data in g.nodes(data=True)
    ]
    edges = [
        GraphBEdge(
            id=data["id"],
            source=src,
            target=dst,
            label=data["label"],
            highlight=data.get("highlight", "normal"),
            attributes=dict(data["attributes"]) if data.get("attributes") else None,
        )
        for src, dst, _key, data in g.edges(keys=True, data=True)
    ]
    return GraphBData(nodes=nodes, edges=edges)
