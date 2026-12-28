from fastapi.testclient import TestClient
from db.repository import SCHEMA_VERSION, SQLiteRepository
from deception.manager import DeceptionManager
from investigation.engine import InvestigationStore
from investigation.models import SecurityEventInput
from main import app
from reports.generator import build_offline_report
from telemetry.service import TelemetryService


def test_sqlite_restart_recovery_and_dedup(tmp_path):
    db_file = str(tmp_path / "adm_test.db")

    # Session 1: ingest, investigate, transform Graph B, simulate telemetry, generate report
    repo1 = SQLiteRepository(db_path=db_file)
    assert repo1.get_schema_version() == SCHEMA_VERSION
    assert repo1.is_empty() is True

    store1 = InvestigationStore(repo=repo1)
    mgr1 = DeceptionManager(store1)
    tel1 = TelemetryService(store1, mgr1)

    store1.ingest_event(
        SecurityEventInput(
            eventId="EVT-PERSIST-1",
            timestamp="2026-12-28T12:00:00Z",
            sourceIp="198.51.100.74",
            destinationIp="10.20.4.12",
            userId="alice.chen",
            deviceId="DEV-01",
            sessionId="SES-01",
            eventType="failed_login",
            severity="Medium",
            description="Persistent test event",
            sourceSystem="Synthetic IdP",
        )
    )
    res = store1.run_investigation()
    inc_id = res["created"][0]
    mgr1.execute(inc_id, strategy="LURE")
    tel_res, err = tel1.simulate_and_merge(inc_id, "srv-01")
    assert err is None and tel_res is not None
    repo1.close()

    # Session 2: simulate backend restart against the same SQLite file
    repo2 = SQLiteRepository(db_path=db_file)
    assert repo2.is_empty() is False
    store2 = InvestigationStore(repo=repo2)
    mgr2 = DeceptionManager(store2)
    tel2 = TelemetryService(store2, mgr2)

    assert inc_id in store2.incidents
    assert inc_id in store2.graphs
    assert len(mgr2.snapshots) == 2
    assert len(mgr2.decisions) == 1
    assert len(tel2.records) == 1

    # Duplicate event after restart is still detected
    dup_ev = store2.ingest_event(
        SecurityEventInput(
            eventId="EVT-PERSIST-1",
            timestamp="2026-12-28T12:00:00Z",
            sourceIp="198.51.100.74",
            destinationIp="10.20.4.12",
            userId="alice.chen",
            deviceId="DEV-01",
            sessionId="SES-01",
            eventType="failed_login",
            severity="Medium",
            description="Persistent test event",
            sourceSystem="Synthetic IdP",
        )
    )
    assert dup_ev.isDuplicate is True

    # Duplicate telemetry after restart is still blocked
    dup_tel, dup_err = tel2.simulate_and_merge(inc_id, "srv-01")
    assert dup_tel is None
    assert dup_err is not None and "Duplicate telemetry" in dup_err
    repo2.close()


def test_offline_report_generator_and_apis():
    client = TestClient(app)
    client.post("/api/simulation/reset")

    gen = client.post("/api/reports/INC-1001")
    assert gen.status_code == 200
    rpt = gen.json()
    assert rpt["engine"] == "offline-template"
    md = rpt["markdownContent"]
    assert "## 1. Executive Summary" in md
    assert "## 17. Defensive Recommendations" in md
    assert "Observed Synthetic" in md
    assert "not calibrated attack probabilities" in md

    fetched = client.get("/api/reports/INC-1001")
    assert fetched.status_code == 200
    assert fetched.json()["reportId"] == rpt["reportId"]

    listed = client.get("/api/reports")
    assert listed.status_code == 200
    assert len(listed.json()) >= 1

    assert client.post("/api/reports/INC-DOES-NOT-EXIST").status_code == 404
    assert client.get("/api/reports/INC-DOES-NOT-EXIST").status_code == 404
