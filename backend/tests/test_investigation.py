from fastapi.testclient import TestClient
from belief.suspicion import calculate_suspicion as calculate_legacy_suspicion
from investigation.engine import InvestigationStore
from investigation.models import SecurityEventInput
from investigation.suspicion import calculate_soc_suspicion, classify_soc_suspicion
from main import app


def _make_event(
    event_id: str,
    timestamp: str,
    event_type: str = "authentication_activity",
    severity: str = "Low",
    user_id: str = "bob.smith",
    device_id: str = "DEV-01",
    source_ip: str = "10.0.1.5",
    session_id: str = "SES-100",
    source_system: str = "Synthetic IdP",
) -> SecurityEventInput:
    return SecurityEventInput(
        eventId=event_id,
        timestamp=timestamp,
        sourceIp=source_ip,
        destinationIp="10.20.4.12",
        userId=user_id,
        deviceId=device_id,
        sessionId=session_id,
        eventType=event_type,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        description=f"Synthetic {event_type} event {event_id}",
        sourceSystem=source_system,
        evidenceOrigin="Observed Synthetic",
    )


def test_valid_and_duplicate_event_ingestion():
    store = InvestigationStore()
    ev1 = store.ingest_event(_make_event("EVT-1", "2026-12-28T05:00:00Z"))
    assert ev1.isDuplicate is False
    assert len(store.events) == 1

    ev1_dup = store.ingest_event(_make_event("EVT-1", "2026-12-28T05:00:00Z"))
    assert ev1_dup.isDuplicate is True
    assert len(store.events) == 2


def test_correlation_incident_creation_and_update():
    store = InvestigationStore()
    store.ingest_event(
        _make_event("EVT-A1", "2026-12-28T06:00:00Z", "failed_login", "Medium")
    )
    res1 = store.run_investigation()
    assert len(res1["created"]) == 1
    inc_id = res1["created"][0]
    assert store.incidents[inc_id].suspicionScore == 15

    # Second correlated event within 30 min window updates the same incident
    store.ingest_event(
        _make_event("EVT-A2", "2026-12-28T06:05:00Z", "abnormal_api_access", "High", source_system="API GW")
    )
    res2 = store.run_investigation()
    assert len(res2["created"]) == 0
    assert inc_id in res2["updated"]
    updated = store.incidents[inc_id]
    assert updated.suspicionScore == 35
    assert len(updated.alertIds) == 2


def test_soc_suspicion_boundaries_and_dedup():
    assert classify_soc_suspicion(0) == "Monitor"
    assert classify_soc_suspicion(39) == "Monitor"
    assert classify_soc_suspicion(40) == "Investigate"
    assert classify_soc_suspicion(69) == "Investigate"
    assert classify_soc_suspicion(70) == "Evaluate deception"
    assert classify_soc_suspicion(100) == "Evaluate deception"

    # Normal activity -> 0 (Monitor)
    normal = [_make_event("N1", "2026-12-28T07:00:00Z", "authentication_activity", "Low")]
    res_normal = calculate_soc_suspicion([ev for ev in [InvestigationStore().ingest_event(e) for e in normal]])
    assert res_normal.score == 0
    assert res_normal.band == "Monitor"

    # Suspicious activity (failed_login +15, abnormal_api_access +20, unfamiliar_login +15 = 50 -> Investigate)
    store_susp = InvestigationStore()
    susp_events = [
        store_susp.ingest_event(_make_event("S1", "2026-12-28T07:01:00Z", "failed_login", "Medium")),
        store_susp.ingest_event(_make_event("S2", "2026-12-28T07:02:00Z", "unfamiliar_login", "High")),
        store_susp.ingest_event(_make_event("S3", "2026-12-28T07:03:00Z", "abnormal_api_access", "High")),
        # Duplicate S3 must NOT increase score
        store_susp.ingest_event(_make_event("S3", "2026-12-28T07:03:00Z", "abnormal_api_access", "High")),
    ]
    res_susp = calculate_soc_suspicion(susp_events)
    assert res_susp.score == 50
    assert res_susp.band == "Investigate"

    # Account compromise (all 5 rules = 100 -> Evaluate deception)
    store_comp = InvestigationStore()
    comp_events = [
        store_comp.ingest_event(_make_event("C1", "2026-12-28T08:00:00Z", "failed_login", "Medium")),
        store_comp.ingest_event(_make_event("C2", "2026-12-28T08:01:00Z", "unfamiliar_login", "High")),
        store_comp.ingest_event(_make_event("C3", "2026-12-28T08:02:00Z", "abnormal_api_access", "High")),
        store_comp.ingest_event(_make_event("C4", "2026-12-28T08:03:00Z", "suspicious_resource_access", "Critical")),
        store_comp.ingest_event(_make_event("C5", "2026-12-28T08:04:00Z", "decoy_interaction", "Critical")),
    ]
    res_comp = calculate_soc_suspicion(comp_events)
    assert res_comp.score == 100
    assert res_comp.band == "Evaluate deception"
    assert "not a calibrated attack probability" in res_comp.disclaimer

    # Original deception suspicion model remains separate and intact
    assert calculate_legacy_suspicion(["port_scan", "failed_login"]) == 38


def test_graph_a_and_timeline_ordering():
    store = InvestigationStore()
    # Ingest out of chronological order
    store.ingest_event(_make_event("EVT-T2", "2026-12-28T09:10:00Z", "suspicious_resource_access", "Critical"))
    store.ingest_event(_make_event("EVT-T1", "2026-12-28T09:00:00Z", "failed_login", "Medium"))
    res = store.run_investigation()
    inc_id = res["created"][0]

    timeline = store.get_timeline(inc_id)
    assert timeline is not None
    assert [item.timestamp for item in timeline] == [
        "2026-12-28T09:00:00Z",
        "2026-12-28T09:10:00Z",
    ]

    graph = store.graphs[inc_id]
    node_ids = [n.id for n in graph.nodes]
    assert len(node_ids) == len(set(node_ids))
    assert f"inc-{inc_id}" in node_ids
    assert "ev-EVT-T1" in node_ids
    assert "ev-EVT-T2" in node_ids


def test_repeated_investigation_prevents_duplicate_audit_logs():
    store = InvestigationStore()
    store.ingest_event(_make_event("EVT-R1", "2026-12-28T10:00:00Z", "failed_login", "Medium"))
    store.run_investigation()
    count_after_first = len(store.audit_logs)
    store.run_investigation()
    assert len(store.audit_logs) == count_after_first


def test_api_endpoints_and_validation():
    client = TestClient(app)

    # Health & summary
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    summary = client.get("/api/dashboard/summary")
    assert summary.status_code == 200
    assert summary.json()["storageMode"] == "in-memory-demonstration-store"

    # Invalid event rejection (422)
    bad = client.post("/api/events", json={"eventId": "", "eventType": "unknown_type"})
    assert bad.status_code == 422

    # Valid event ingestion (201) and duplicate (200)
    payload = _make_event("EVT-API-1", "2026-12-28T11:00:00Z", "failed_login", "Medium", user_id="zoe.park").model_dump()
    created = client.post("/api/events", json=payload)
    assert created.status_code == 201
    dup = client.post("/api/events", json=payload)
    assert dup.status_code == 200
    assert dup.json()["isDuplicate"] is True

    # Run investigation and fetch incident, graph, timeline
    run_res = client.post("/api/investigation/run", json={"event_ids": ["EVT-API-1"]})
    assert run_res.status_code == 200
    inc_id = run_res.json()["created"][0]

    assert client.get(f"/api/incidents/{inc_id}").status_code == 200
    assert client.get(f"/api/incidents/{inc_id}/graph").status_code == 200
    assert client.get(f"/api/incidents/{inc_id}/timeline").status_code == 200
    assert client.get("/api/incidents/INC-DOES-NOT-EXIST").status_code == 404
    assert client.get("/api/audit/logs").status_code == 200
