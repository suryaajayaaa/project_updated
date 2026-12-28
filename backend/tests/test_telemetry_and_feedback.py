from fastapi.testclient import TestClient
from main import app


def test_telemetry_validation_and_feedback_loop():
    client = TestClient(app)
    client.post("/api/simulation/reset")

    # Invalid incident -> 404
    bad_inc = client.post(
        "/api/telemetry/simulate",
        json={"incident_id": "INC-9999", "resource_id": "srv-01"},
    )
    assert bad_inc.status_code == 404

    # Invalid resource -> 404
    bad_res = client.post(
        "/api/telemetry/simulate",
        json={"incident_id": "INC-1001", "resource_id": "nonexistent-node"},
    )
    assert bad_res.status_code == 404

    # Capture original incident before telemetry
    before_inc = client.get("/api/incidents/INC-1001").json()
    before_susp = before_inc["suspicionScore"]
    before_conf = before_inc["evidenceConfidence"]

    # Valid telemetry simulation
    ok = client.post(
        "/api/telemetry/simulate",
        json={"incident_id": "INC-1001", "resource_id": "srv-01 (Decoy Server: fin-app-decoy-01)"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["telemetry"]["evidenceOrigin"] == "Simulated Decoy Telemetry"
    assert body["telemetry"]["feedbackStatus"] == "Merged into Graph A"
    assert body["incident"]["suspicionScore"] == min(100, before_susp + 25)
    # Observed-evidence confidence must not be inflated by simulated decoy telemetry
    assert body["incident"]["evidenceConfidence"] == before_conf

    # Duplicate telemetry in same graph version -> 409 Conflict
    dup = client.post(
        "/api/telemetry/simulate",
        json={"incident_id": "INC-1001", "resource_id": "srv-01"},
    )
    assert dup.status_code == 409

    # Telemetry list & Graph A updated
    tlist = client.get("/api/telemetry").json()
    assert len(tlist) == 1
    graph_a = client.get("/api/incidents/INC-1001/graph").json()
    assert any(n["type"] == "event" for n in graph_a["nodes"])


def test_simulation_scenarios_and_bounded_controller():
    client = TestClient(app)
    client.post("/api/simulation/reset")

    scenarios = client.get("/api/simulation/scenarios").json()
    assert len(scenarios) == 3

    # 1. Normal activity -> NO_ACTION_SELECTED
    res_norm = client.post("/api/simulation/run", json={"scenario_id": "sim-normal"})
    assert res_norm.status_code == 200
    assert res_norm.json()["controller"]["terminationReason"] == "NO_ACTION_SELECTED"

    # 2. Unsafe transformation -> SAFETY_VALIDATION_FAILED
    res_unsafe = client.post("/api/simulation/run", json={"scenario_id": "sim-unsafe"})
    assert res_unsafe.status_code == 200
    assert res_unsafe.json()["controller"]["terminationReason"] == "SAFETY_VALIDATION_FAILED"

    # 3. Account compromise -> bounded by max_cycles=2
    client.post("/api/simulation/reset")
    res_comp = client.post(
        "/api/simulation/run",
        json={"scenario_id": "sim-compromise", "max_cycles": 2},
    )
    assert res_comp.status_code == 200
    ctrl = res_comp.json()["controller"]
    assert ctrl["cycleCount"] == 2
    assert ctrl["terminationReason"] == "MAX_CYCLES_REACHED"

    # 4. Manual stop
    stop_res = client.post("/api/simulation/stop")
    assert stop_res.status_code == 200
    assert stop_res.json()["terminationReason"] == "USER_STOPPED"
