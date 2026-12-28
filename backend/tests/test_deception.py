from fastapi.testclient import TestClient
from deception.graph_b import BASELINE_EDGE_IDS, BASELINE_NODE_IDS, create_baseline_graph_b
from deception.manager import DeceptionManager
from deception.safety import MAX_DECOY_NODES
from investigation.engine import InvestigationStore
from investigation.models import SecurityEventInput
from main import app


def _seed_store_with_high_and_low_incidents() -> tuple[InvestigationStore, str, str]:
    store = InvestigationStore()
    # High-risk incident (4 events -> suspicion 75, High confidence)
    for idx, (etype, sev, src) in enumerate(
        [
            ("failed_login", "Medium", "IdP"),
            ("unfamiliar_login", "High", "AuthGW"),
            ("abnormal_api_access", "High", "APIGW"),
            ("suspicious_resource_access", "Critical", "EDR"),
        ],
        start=1,
    ):
        store.ingest_event(
            SecurityEventInput(
                eventId=f"EVT-H{idx}",
                timestamp=f"2026-12-28T04:0{idx}:00Z",
                sourceIp="198.51.100.74",
                destinationIp="10.20.4.12",
                userId="alice.chen",
                deviceId="DEV-01",
                sessionId="SES-01",
                eventType=etype,  # type: ignore[arg-type]
                severity=sev,  # type: ignore[arg-type]
                description=f"High risk event {idx}",
                sourceSystem=src,
            )
        )
    res_high = store.run_investigation()
    high_id = res_high["created"][0]

    # Low-risk incident (1 event -> suspicion 0, Low confidence)
    store.ingest_event(
        SecurityEventInput(
            eventId="EVT-L1",
            timestamp="2026-12-28T05:00:00Z",
            sourceIp="10.0.0.5",
            destinationIp="10.20.4.12",
            userId="bob.smith",
            deviceId="DEV-02",
            sessionId="SES-02",
            eventType="authentication_activity",
            severity="Low",
            description="Routine login",
            sourceSystem="IdP",
        )
    )
    res_low = store.run_investigation(event_ids=["EVT-L1"])
    low_id = res_low["created"][0]
    return store, high_id, low_id


def test_baseline_graph_b_creation():
    g = create_baseline_graph_b()
    assert g.number_of_nodes() == 10
    assert g.number_of_edges() == 9
    assert set(g.nodes) == set(BASELINE_NODE_IDS)
    present_edges = {d["id"] for _u, _v, _k, d in g.edges(keys=True, data=True)}
    assert present_edges == set(BASELINE_EDGE_IDS)
    assert all(d["attributes"]["synthetic"] is True for _n, d in g.nodes(data=True))


def test_all_five_strategies_and_snapshot_diffs():
    store, high_id, _low_id = _seed_store_with_high_and_low_incidents()
    mgr = DeceptionManager(store)

    # 1. LURE (+1 node, +1 edge)
    r1 = mgr.execute(high_id, strategy="LURE")
    assert r1 is not None
    assert r1["decision"]["safetyStatus"] == "Passed"
    assert r1["decision"]["executionStatus"] == "Simulated"
    assert r1["snapshot"]["nodeDelta"] == 1
    assert r1["snapshot"]["edgeDelta"] == 1
    assert r1["snapshot"]["beforeSnapshotId"] == "SNAP-001"

    # 2. DELAY (0 node delta, modifies app-01 responseDelayMs)
    r2 = mgr.execute(high_id, strategy="DELAY")
    assert r2 is not None
    assert r2["decision"]["executionStatus"] == "Simulated"
    assert r2["snapshot"]["nodeDelta"] == 0
    assert "app-01" in r2["snapshot"]["modifiedNodeIds"]
    assert r2["snapshot"]["beforeSnapshotId"] == r1["snapshot"]["snapshotId"]

    # 3. REDIRECT (0 node delta, redirects eb-3 -> srv-01)
    r3 = mgr.execute(high_id, strategy="REDIRECT")
    assert r3 is not None
    assert r3["decision"]["executionStatus"] == "Simulated"
    assert "eb-3" in r3["snapshot"]["changedEdgeIds"]

    # 4. EXPAND (+2 nodes, +2 edges)
    r4 = mgr.execute(high_id, strategy="EXPAND")
    assert r4 is not None
    assert r4["decision"]["executionStatus"] == "Simulated"
    assert r4["snapshot"]["nodeDelta"] == 2
    assert r4["snapshot"]["edgeDelta"] == 2

    # 5. MODIFY (0 node delta, updates doc-01 attributes)
    r5 = mgr.execute(high_id, strategy="MODIFY")
    assert r5 is not None
    assert r5["decision"]["executionStatus"] == "Simulated"
    assert "doc-01" in r5["snapshot"]["modifiedNodeIds"]
    assert len(r5["snapshot"]["attributeChanges"]) == 2

    # Baseline nodes & edges remain preserved
    assert all(mgr.graph_b.has_node(nid) for nid in BASELINE_NODE_IDS)


def test_low_risk_and_no_action_decision():
    store, _high_id, low_id = _seed_store_with_high_and_low_incidents()
    mgr = DeceptionManager(store)

    eval_res = mgr.evaluate(low_id)
    assert eval_res is not None
    assert eval_res["strategy"] == "NO ACTION"

    exec_res = mgr.execute(low_id)
    assert exec_res is not None
    assert exec_res["decision"]["strategy"] == "NO ACTION"
    assert exec_res["decision"]["executionStatus"] == "No Action"
    assert exec_res["snapshot"]["nodeDelta"] == 0


def test_unsafe_rejection_and_atomic_rollback():
    store, high_id, _low_id = _seed_store_with_high_and_low_incidents()
    mgr = DeceptionManager(store)
    before_nodes = mgr.graph_b.number_of_nodes()

    rejected = mgr.execute(high_id, strategy="LURE", force_unsafe=True)
    assert rejected is not None
    assert rejected["decision"]["safetyStatus"] == "Rejected"
    assert rejected["decision"]["executionStatus"] == "Blocked"
    assert mgr.graph_b.number_of_nodes() == before_nodes


def test_duplicate_prevention_and_explicit_repeat_cycle():
    store, high_id, _low_id = _seed_store_with_high_and_low_incidents()
    mgr = DeceptionManager(store)

    first = mgr.execute(high_id, strategy="LURE", cycle=1)
    assert first is not None
    assert first["decision"]["executionStatus"] == "Simulated"

    # Duplicate in same cycle is blocked
    dup = mgr.execute(high_id, strategy="LURE", cycle=1)
    assert dup is not None
    assert dup["decision"]["safetyStatus"] == "Rejected"
    assert dup["decision"]["executionStatus"] == "Blocked"

    # Explicit subsequent cycle succeeds
    second = mgr.execute(high_id, strategy="LURE", cycle=2, allow_repeat_cycle=True)
    assert second is not None
    assert second["decision"]["executionStatus"] == "Simulated"


def test_graph_resource_limit_40_nodes():
    store, high_id, _low_id = _seed_store_with_high_and_low_incidents()
    mgr = DeceptionManager(store)
    # Fill Graph B up to MAX_DECOY_NODES (40)
    while mgr.graph_b.number_of_nodes() < MAX_DECOY_NODES:
        idx = mgr.graph_b.number_of_nodes()
        nid = f"extra-{idx}"
        mgr.graph_b.add_node(
            nid,
            label=nid,
            type="fake_document",
            x=0.5,
            y=0.5,
            highlight="normal",
            attributes={"synthetic": True},
        )
        mgr.graph_b.add_edge("dir-01", nid, key=f"e-{nid}", id=f"e-{nid}", label="hosts", highlight="normal")

    blocked = mgr.execute(high_id, strategy="LURE", allow_repeat_cycle=True)
    assert blocked is not None
    assert blocked["decision"]["safetyStatus"] == "Rejected"
    assert blocked["decision"]["executionStatus"] == "Blocked"


def test_deception_api_endpoints():
    client = TestClient(app)
    client.post("/api/simulation/reset")

    g_res = client.get("/api/deception/graph")
    assert g_res.status_code == 200
    assert len(g_res.json()["nodes"]) == 10

    eval_res = client.post("/api/deception/evaluate", json={"incident_id": "INC-1001"})
    assert eval_res.status_code == 200
    assert eval_res.json()["strategy"] in {"LURE", "DELAY", "REDIRECT", "EXPAND", "MODIFY", "NO ACTION"}

    exec_res = client.post(
        "/api/deception/execute",
        json={"incident_id": "INC-1001", "strategy": "LURE"},
    )
    assert exec_res.status_code == 200
    assert exec_res.json()["decision"]["executionStatus"] == "Simulated"

    assert client.get("/api/deception/decisions").status_code == 200
    assert client.get("/api/deception/snapshots").status_code == 200
    assert client.post("/api/deception/evaluate", json={"incident_id": "INC-9999"}).status_code == 404
    assert client.post("/api/deception/execute", json={"incident_id": "INC-9999"}).status_code == 404
