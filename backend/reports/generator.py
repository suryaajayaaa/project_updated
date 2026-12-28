"""Deterministic offline Investigation Report Engine (zero external AI dependency)."""

from datetime import datetime, timezone
from typing import Dict, List, Optional
from deception.models import DeceptionDecision, GraphSnapshot
from investigation.models import Incident, SecurityEvent
from pydantic import BaseModel
from telemetry.models import DecoyTelemetryRecord


class InvestigationReport(BaseModel):
    reportId: str
    incidentId: str
    title: str
    engine: str = "offline-template"
    createdAt: str
    summary: str
    markdownContent: str


def build_offline_report(
    incident: Incident,
    events: List[SecurityEvent],
    decisions: List[DeceptionDecision],
    snapshots: List[GraphSnapshot],
    telemetry: List[DecoyTelemetryRecord],
    cycle_history: Optional[List[Dict[str, object]]] = None,
    report_seq: int = 1,
) -> InvestigationReport:
    """Generate a structured 17-section Markdown investigation report from stored evidence."""
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    report_id = f"RPT-PY-{report_seq:04d}"

    inc_events = sorted(
        [e for e in events if not e.isDuplicate and (e.eventId in incident.alertIds or e.incidentId == incident.id)],
        key=lambda e: e.timestamp,
    )
    inc_decisions = [d for d in decisions if d.incidentId == incident.id]
    inc_snaps = [s for s in snapshots if s.incidentId == incident.id]
    inc_tel = [t for t in telemetry if t.incidentId == incident.id]
    cycles = cycle_history or []

    lines = [
        f"# Investigation Report — {incident.id}",
        f"**Title:** {incident.title}",
        "**Engine:** Offline Deterministic Template (Zero External API Cost)",
        f"**Generated:** {now}",
        "**Data Classification:** Synthetic Demonstration Dataset",
        "",
        "## 1. Executive Summary",
        (
            f"Incident **{incident.id}** currently holds status **{incident.status}** with severity "
            f"**{incident.severityClass} ({incident.severityScore}/100)**, experimental rule-based suspicion score "
            f"**{incident.suspicionScore}/100**, and observed-evidence confidence **{incident.evidenceConfidence}**. "
            f"Selected deception strategy: **{incident.selectedStrategy}**."
        ),
        "",
        "## 2. Incident Details",
        f"- **Incident ID:** {incident.id}",
        f"- **Created:** {incident.createdAt}",
        f"- **Updated:** {incident.updatedAt}",
        f"- **Affected Users:** {', '.join(incident.affectedUsers) or 'None'}",
        f"- **Affected Devices:** {', '.join(incident.affectedDevices) or 'None'}",
        f"- **Related IP Addresses:** {', '.join(incident.relatedIps) or 'None'}",
        f"- **Related Sessions:** {', '.join(incident.relatedSessions) or 'None'}",
        "",
        f"## 3. Observed Synthetic Security Alerts ({len(inc_events)})",
        *(
            [
                f"- `{e.eventId}` [{e.severity}] {e.timestamp} — {e.eventType}: {e.description} *(Origin: {e.evidenceOrigin})*"
                for e in inc_events
            ]
            or ["- No observed synthetic alerts recorded."]
        ),
        "",
        "## 4. Alert Correlation Reasons",
        *([f"- {r}" for r in incident.correlationReasons] or ["- None recorded."]),
        "",
        "## 5. Incident Chronology",
        *(
            [f"- {e.timestamp} — `{e.eventId}` ({e.eventType}) [{e.evidenceOrigin}]" for e in inc_events]
            or ["- No chronological events."]
        ),
        "",
        "## 6. Possible Activity Sequence (Observed vs. Inferred)",
        *(
            [f"{s.step}. **{s.label}** ({s.timestamp}) — {s.detail} *[{s.origin}]*" for s in incident.attackSequence]
            or ["- No sequence steps recorded."]
        ),
        "",
        "## 7. Severity Assessment",
        f"- **Severity Score:** {incident.severityScore}/100 (**{incident.severityClass}**)",
        "",
        "## 8. Suspicion Score & Triggered Rules",
        "> Note: Suspicion scores are experimental demonstration rules (0–39 Monitor, 40–69 Investigate, 70–100 Evaluate deception), not calibrated attack probabilities.",
        f"- **Total Suspicion Score:** {incident.suspicionScore}/100",
        *(
            [
                f"- **{f.label}** (+{f.weight}): {'TRIGGERED' if f.triggered else 'Not triggered'} — {f.reason}"
                for f in incident.suspicionFactors
            ]
        ),
        "",
        "## 9. Evidence Confidence Assessment",
        f"- **Confidence Level:** {incident.evidenceConfidence}",
        f"- **Assessment:** {incident.confidenceReason}",
        "",
        "## 10. Threat Indicators (Demonstration Data — Not Externally Verified)",
        *([f"- `{ind}`" for ind in incident.threatIndicators] or ["- None extracted."]),
        "",
        f"## 11. Adaptive Deception Decisions ({len(inc_decisions)})",
        *(
            [
                f"- **{d.decisionId}** — Strategy: **{d.strategy}** | Safety: **{d.safetyStatus}** | Execution: **{d.executionStatus}** — {d.explanation}"
                for d in inc_decisions
            ]
            or ["- No deception decisions recorded yet."]
        ),
        "",
        "## 12. Safety Validation Results",
        *(
            [
                f"- **{d.decisionId} ({d.strategy})**: {d.safetyStatus} ({len(d.safetyChecks)} checks evaluated)"
                for d in inc_decisions
            ]
            or ["- No safety validations recorded."]
        ),
        "",
        f"## 13. Graph Transformation Summary ({len(inc_snaps)} snapshots)",
        *(
            [
                f"- **{s.snapshotId}** ({s.strategy}): nodeDelta={s.nodeDelta:+d}, edgeDelta={s.edgeDelta:+d} — {s.summary}"
                for s in inc_snaps
            ]
            or ["- No Graph B transformations recorded for this incident."]
        ),
        "",
        f"## 14. Simulated Decoy Telemetry ({len(inc_tel)})",
        *(
            [
                f"- **{t.telemetryId}** on `{t.resourceId}` ({t.interactionType}) — Status: **{t.feedbackStatus}** *(Origin: {t.evidenceOrigin})*"
                for t in inc_tel
            ]
            or ["- No simulated decoy telemetry recorded."]
        ),
        "",
        f"## 15. Adaptive Feedback Cycle History ({len(cycles)})",
        *(
            [
                f"- Cycle {c.get('cycle')}: strategy={c.get('selectedStrategy')}, suspicion {c.get('suspicionBefore')} -> {c.get('suspicionAfter')}, safety={c.get('safetyStatus')}"
                for c in cycles
            ]
            or ["- No automated feedback cycles recorded."]
        ),
        "",
        "## 16. Uncertainties & Limitations",
        "- All events, indicators, and decoy interactions are synthetic demonstration records.",
        "- Suspicion scores are experimental rule weights, not calibrated attack probabilities.",
        "- Real network containment and external threat feed lookups are not performed.",
        "",
        "## 17. Defensive Recommendations",
        *([f"- {r}" for r in incident.recommendations] or ["- Continue monitoring."]),
    ]

    return InvestigationReport(
        reportId=report_id,
        incidentId=incident.id,
        title=f"{incident.id} — Offline Template Report",
        engine="offline-template",
        createdAt=now,
        summary=f"{incident.severityClass} ({incident.severityScore}/100) · Suspicion {incident.suspicionScore}/100 · Strategy {incident.selectedStrategy}",
        markdownContent="\n".join(lines),
    )
