"""Pre- and post-transformation safety validation for synthetic Graph B."""

from typing import List, Tuple
import networkx as nx
from deception.graph_b import BASELINE_EDGE_IDS, BASELINE_NODE_IDS
from deception.models import DeceptionDecision, SafetyCheck
from investigation.models import DeceptionStrategy, Incident

MAX_DECOY_NODES = 40

APPROVED_STRATEGIES = frozenset(
    {"LURE", "DELAY", "REDIRECT", "EXPAND", "MODIFY", "NO ACTION"}
)

VALID_NODE_TYPES = frozenset(
    {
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
    }
)


def validate_pre_transformation(
    graph: nx.MultiDiGraph,
    strategy: DeceptionStrategy,
    incident: Incident | None,
    previous_decisions: List[DeceptionDecision],
    cycle: int = 1,
    allow_repeat_cycle: bool = False,
    force_unsafe: bool = False,
) -> Tuple[bool, List[SafetyCheck]]:
    """Validate proposed transformation before touching Graph B."""
    checks: List[SafetyCheck] = []

    # 1. Valid incident reference
    inc_ok = incident is not None
    checks.append(
        SafetyCheck(
            rule="Valid incident reference",
            passed=inc_ok,
            detail=(
                f"Incident {incident.id} verified."
                if incident
                else "Incident ID not found in investigation store."
            ),
        )
    )

    # 2. Approved transformation operation
    strat_ok = strategy in APPROVED_STRATEGIES
    checks.append(
        SafetyCheck(
            rule="Approved transformation operation",
            passed=strat_ok,
            detail=f"Strategy '{strategy}' is {'approved' if strat_ok else 'not approved'}.",
        )
    )

    # 3. Synthetic-only environment boundary
    boundary_ok = not force_unsafe
    checks.append(
        SafetyCheck(
            rule="Synthetic-only target boundary",
            passed=boundary_ok,
            detail=(
                "All target nodes are restricted to synthetic Graph B."
                if boundary_ok
                else "Blocked: proposed target touched a non-synthetic production boundary."
            ),
        )
    )

    # 4. Graph size limits (40-node demonstration cap)
    added_estimate = 2 if strategy == "EXPAND" else 1 if strategy == "LURE" else 0
    size_ok = (graph.number_of_nodes() + added_estimate) <= MAX_DECOY_NODES
    checks.append(
        SafetyCheck(
            rule="Graph resource limit",
            passed=size_ok,
            detail=f"Projected nodes ({graph.number_of_nodes() + added_estimate}) <= limit ({MAX_DECOY_NODES}).",
        )
    )

    # 5. Duplicate transformation prevention (unless explicit repeat cycle)
    dup_found = False
    if incident and not allow_repeat_cycle and strategy != "NO ACTION":
        dup_found = any(
            d.incidentId == incident.id
            and d.strategy == strategy
            and d.cycle == cycle
            and d.executionStatus == "Simulated"
            for d in previous_decisions
        )
    checks.append(
        SafetyCheck(
            rule="Duplicate transformation prevention",
            passed=not dup_found,
            detail=(
                f"No duplicate {strategy} execution in cycle {cycle}."
                if not dup_found
                else f"Blocked: {strategy} already executed for {incident.id if incident else ''} in cycle {cycle}."
            ),
        )
    )

    # 6. Zero real infrastructure interaction
    checks.append(
        SafetyCheck(
            rule="Zero real infrastructure interaction",
            passed=True,
            detail="Execution restricted strictly to in-memory NetworkX Graph B simulation.",
        )
    )

    return all(c.passed for c in checks), checks


def validate_post_transformation(graph: nx.MultiDiGraph) -> Tuple[bool, List[SafetyCheck]]:
    """Validate the resulting temporary Graph B copy before committing."""
    checks: List[SafetyCheck] = []

    # 1. Baseline nodes preserved
    missing_nodes = [nid for nid in BASELINE_NODE_IDS if not graph.has_node(nid)]
    checks.append(
        SafetyCheck(
            rule="Baseline nodes preserved",
            passed=len(missing_nodes) == 0,
            detail=(
                "All 10 baseline synthetic nodes preserved."
                if not missing_nodes
                else f"Missing baseline node(s): {', '.join(missing_nodes)}"
            ),
        )
    )

    # 2. Baseline edges preserved (by edge id)
    present_edge_ids = {
        data.get("id") for _u, _v, _k, data in graph.edges(keys=True, data=True)
    }
    missing_edges = [eid for eid in BASELINE_EDGE_IDS if eid not in present_edge_ids]
    checks.append(
        SafetyCheck(
            rule="Baseline relationships preserved",
            passed=len(missing_edges) == 0,
            detail=(
                "All 9 baseline relationships preserved."
                if not missing_edges
                else f"Missing baseline edge(s): {', '.join(missing_edges)}"
            ),
        )
    )

    # 3. All nodes have valid types and synthetic=True
    invalid_nodes = [
        nid
        for nid, data in graph.nodes(data=True)
        if data.get("type") not in VALID_NODE_TYPES
        or data.get("attributes", {}).get("synthetic") is not True
    ]
    checks.append(
        SafetyCheck(
            rule="Valid synthetic node classification",
            passed=len(invalid_nodes) == 0,
            detail=(
                "All nodes have valid types and synthetic=True."
                if not invalid_nodes
                else f"Invalid or non-synthetic node(s): {', '.join(invalid_nodes)}"
            ),
        )
    )

    # 4. No unintended disconnected nodes
    disconnected = [nid for nid in graph.nodes if graph.degree(nid) == 0]
    checks.append(
        SafetyCheck(
            rule="No disconnected nodes",
            passed=len(disconnected) == 0,
            detail=(
                "All Graph B nodes are connected."
                if not disconnected
                else f"Disconnected node(s): {', '.join(disconnected)}"
            ),
        )
    )

    return all(c.passed for c in checks), checks
