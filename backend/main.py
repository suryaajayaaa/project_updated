from datetime import datetime, timezone
import os
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from security.auth import (
    AuthContext,
    SlidingWindowRateLimiter,
    get_auth_context,
    is_auth_required,
    require_verified_user,
)
from db.repository import SQLiteRepository
from deception.manager import DeceptionManager
from deception.models import DeceptionEvaluateRequest, DeceptionExecuteRequest
from investigation.engine import InvestigationStore
from investigation.models import (
    EventsUploadRequest,
    InvestigationRunRequest,
    SecurityEventInput,
)
from reports.generator import build_offline_report
from simulation.controller import SCENARIOS, FeedbackController, SimulationRunRequest
from telemetry.models import TelemetrySimulateRequest
from telemetry.service import TelemetryService

app = FastAPI(
    title="Adaptive Deception Mesh Backend",
    version="0.2.0",
    description="FastAPI backend for synthetic graph-based Adaptive Deception Mesh investigation.",
)

_env_origins = [
    o.strip()
    for o in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if o.strip()
]
ALLOWED_ORIGINS = list(
    dict.fromkeys(
        [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "https://project-updated-three.vercel.app",
            *_env_origins,
        ]
    )
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "120")),
    window_seconds=60,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_ip):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded. Please retry later."},
        )
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > 1_048_576:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": "Request payload exceeds 1 MB limit."},
        )
    return await call_next(request)


def create_seeded_store(repo: SQLiteRepository | None = None) -> InvestigationStore:
    """Create an investigation store, seeding only when the repository is empty."""
    s = InvestigationStore(repo=repo)
    if repo is not None and not repo.is_empty():
        return s
    seed_events = [
        SecurityEventInput(
            eventId="EVT-PY-1001",
            timestamp="2026-12-28T04:10:00Z",
            sourceIp="198.51.100.44",
            destinationIp="10.20.4.12",
            userId="alice.chen",
            deviceId="DEV-WKSTN-07",
            sessionId="SES-8812",
            eventType="failed_login",
            severity="Medium",
            description="Repeated failed SSO authentication attempts from external IP.",
            sourceSystem="Synthetic IdP",
            evidenceOrigin="Observed Synthetic",
        ),
        SecurityEventInput(
            eventId="EVT-PY-1002",
            timestamp="2026-12-28T04:14:00Z",
            sourceIp="198.51.100.44",
            destinationIp="10.20.4.12",
            userId="alice.chen",
            deviceId="DEV-WKSTN-07",
            sessionId="SES-8812",
            eventType="unfamiliar_login",
            severity="High",
            description="Unfamiliar login origin accepted after prior authentication failures.",
            sourceSystem="Synthetic Auth Gateway",
            evidenceOrigin="Observed Synthetic",
        ),
        SecurityEventInput(
            eventId="EVT-PY-1003",
            timestamp="2026-12-28T04:18:00Z",
            sourceIp="198.51.100.44",
            destinationIp="10.20.8.90",
            userId="alice.chen",
            deviceId="DEV-WKSTN-07",
            sessionId="SES-8812",
            eventType="abnormal_api_access",
            severity="High",
            description="High-frequency directory enumeration API calls.",
            sourceSystem="Synthetic API Telemetry",
            evidenceOrigin="Observed Synthetic",
        ),
        SecurityEventInput(
            eventId="EVT-PY-1004",
            timestamp="2026-12-28T04:22:00Z",
            sourceIp="198.51.100.44",
            destinationIp="10.20.9.50",
            userId="alice.chen",
            deviceId="DEV-WKSTN-07",
            sessionId="SES-8812",
            eventType="suspicious_resource_access",
            severity="Critical",
            description="Attempted access to restricted internal customer database endpoint.",
            sourceSystem="Synthetic Endpoint Sensor",
            evidenceOrigin="Observed Synthetic",
        ),
    ]
    s.ingest_batch(seed_events)
    s.run_investigation()
    return s


repo = SQLiteRepository()
store = create_seeded_store(repo)
deception_manager = DeceptionManager(store)
telemetry_service = TelemetryService(store, deception_manager)
feedback_controller = FeedbackController(store, deception_manager, telemetry_service)


@app.get("/api/health")
def get_health():
    """Health check endpoint matching createFastApiClient().getHealth()."""
    return {
        "status": "ok",
        "version": "0.3.0",
        "service": "adaptive-deception-mesh-backend",
        "mode": "synthetic-simulation",
        "authRequired": is_auth_required(),
        "storage": f"sqlite:{repo.db_path}",
        "storageWarning": "Local/Render SQLite (/tmp/adm.db) is ephemeral on cloud spin-down/redeploy; not permanent cloud persistence.",
        "schemaVersion": repo.get_schema_version(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/dashboard/summary")
def get_dashboard_summary(_auth: AuthContext = Depends(get_auth_context)):
    return store.get_dashboard_summary()


@app.get("/api/events")
def get_events(_auth: AuthContext = Depends(get_auth_context)):
    return [ev.model_dump() for ev in store.events]


@app.post("/api/events", status_code=status.HTTP_201_CREATED)
def create_event(
    event: SecurityEventInput,
    response: Response,
    _auth: AuthContext = Depends(get_auth_context),
):
    result = store.ingest_event(event)
    if result.isDuplicate:
        response.status_code = status.HTTP_200_OK
    return result.model_dump()


@app.post("/api/events/upload")
def upload_events(payload: EventsUploadRequest):
    return store.ingest_batch(payload.events)


@app.post("/api/investigation/run")
def run_investigation(payload: InvestigationRunRequest | None = None):
    req = payload or InvestigationRunRequest()
    result = store.run_investigation(
        event_ids=req.event_ids or None,
        correlation_window_minutes=req.correlation_window_minutes,
    )
    return {
        "incidents": [inc.model_dump() for inc in result["incidents"]],
        "created": result["created"],
        "updated": result["updated"],
        "graphs": result["graphs"],
    }


@app.get("/api/incidents")
def get_incidents():
    return [inc.model_dump() for inc in store.incidents.values()]


@app.get("/api/incidents/{incident_id}")
def get_incident_by_id(incident_id: str):
    inc = store.incidents.get(incident_id)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return inc.model_dump()


@app.get("/api/incidents/{incident_id}/graph")
def get_incident_graph(incident_id: str):
    graph = store.graphs.get(incident_id)
    if not graph:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Graph for incident '{incident_id}' not found.",
        )
    return graph.model_dump()


@app.get("/api/incidents/{incident_id}/timeline")
def get_incident_timeline(incident_id: str):
    timeline = store.get_timeline(incident_id)
    if timeline is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Timeline for incident '{incident_id}' not found.",
        )
    return [item.model_dump() for item in timeline]


@app.get("/api/audit/logs")
def get_audit_logs():
    return [log.model_dump() for log in store.audit_logs]


@app.get("/api/deception/graph")
def get_deception_graph():
    return deception_manager.get_current_graph().model_dump()


@app.post("/api/deception/evaluate")
def evaluate_deception(payload: DeceptionEvaluateRequest):
    result = deception_manager.evaluate(payload.incident_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{payload.incident_id}' not found.",
        )
    return result


@app.post("/api/deception/execute")
def execute_deception(payload: DeceptionExecuteRequest):
    result = deception_manager.execute(
        incident_id=payload.incident_id,
        strategy=payload.strategy,
        force_unsafe=payload.force_unsafe,
        cycle=payload.cycle,
        allow_repeat_cycle=payload.allow_repeat_cycle,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{payload.incident_id}' not found.",
        )
    return result


@app.get("/api/deception/decisions")
def get_deception_decisions():
    return [d.model_dump() for d in deception_manager.decisions]


@app.get("/api/deception/snapshots")
def get_deception_snapshots():
    return [s.model_dump() for s in deception_manager.snapshots]


@app.get("/api/telemetry")
def get_telemetry():
    return [t.model_dump() for t in telemetry_service.records]


@app.post("/api/telemetry/simulate")
def simulate_telemetry(payload: TelemetrySimulateRequest):
    result, err = telemetry_service.simulate_and_merge(
        incident_id=payload.incident_id,
        raw_resource_id=payload.resource_id,
        decision_id=payload.decision_id,
        interaction_type=payload.interaction_type,
    )
    if err:
        code = (
            status.HTTP_409_CONFLICT
            if "Duplicate telemetry" in err
            else status.HTTP_404_NOT_FOUND
        )
        raise HTTPException(status_code=code, detail=err)
    return result


@app.get("/api/simulation/scenarios")
def get_simulation_scenarios():
    return SCENARIOS


@app.get("/api/simulation/status")
def get_simulation_status():
    return feedback_controller.get_status()


@app.post("/api/simulation/run")
def run_simulation(payload: SimulationRunRequest):
    result = feedback_controller.run_scenario(
        scenario_id=payload.scenario_id,
        max_cycles=payload.max_cycles,
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Simulation scenario '{payload.scenario_id}' not found.",
        )
    return result


@app.post("/api/simulation/stop")
def stop_simulation():
    return feedback_controller.stop()


@app.post("/api/simulation/reset")
def reset_simulation(_auth: AuthContext = Depends(require_verified_user)):
    global store, deception_manager, telemetry_service, feedback_controller
    repo.clear_all()
    store = create_seeded_store(repo)
    deception_manager = DeceptionManager(store)
    telemetry_service = TelemetryService(store, deception_manager)
    feedback_controller = FeedbackController(store, deception_manager, telemetry_service)
    return {"status": "reset", "storage": f"sqlite:{repo.db_path}"}


@app.get("/api/reports")
def list_reports():
    return repo.load_reports()


@app.post("/api/reports/{incident_id}")
def generate_report(incident_id: str):
    inc = store.incidents.get(incident_id)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    existing = repo.load_reports()
    report = build_offline_report(
        incident=inc,
        events=store.events,
        decisions=deception_manager.decisions,
        snapshots=deception_manager.snapshots,
        telemetry=telemetry_service.records,
        cycle_history=[c.model_dump() for c in feedback_controller.cycle_history],
        report_seq=len(existing) + 1,
    )
    report_dict = report.model_dump()
    repo.save_report(report_dict)
    store._record_audit(
        "Report Generation",
        f"Generated offline-template report {report.reportId} for {inc.id}.",
        "Success",
    )
    return report_dict


@app.get("/api/reports/{incident_id}")
def get_report(incident_id: str):
    reports = repo.load_reports(incident_id=incident_id)
    if not reports:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No report found for incident '{incident_id}'.",
        )
    return reports[0]
