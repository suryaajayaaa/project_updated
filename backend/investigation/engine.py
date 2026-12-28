"""Modular Python Investigation Engine & In-Memory Demonstration Store."""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple
from investigation.graph_a import build_graph_a
if TYPE_CHECKING:
    from db.repository import SQLiteRepository
from investigation.models import (
    AttackStep,
    AuditLog,
    ConfidenceLevel,
    GraphData,
    Incident,
    SecurityEvent,
    SecurityEventInput,
    SeverityLevel,
    TimelineItem,
)
from investigation.suspicion import calculate_soc_suspicion


def _parse_iso(ts: str) -> datetime:
    iso = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_iso(ts: str) -> str:
    return _parse_iso(ts).isoformat().replace("+00:00", "Z")


def normalize_event(raw: SecurityEventInput) -> SecurityEvent:
    """Normalize a validated SecurityEventInput into canonical SecurityEvent form."""
    return SecurityEvent(
        eventId=raw.eventId.strip(),
        timestamp=_normalize_iso(raw.timestamp),
        sourceIp=raw.sourceIp.strip(),
        destinationIp=raw.destinationIp.strip(),
        userId=raw.userId.strip().lower(),
        deviceId=raw.deviceId.strip(),
        sessionId=raw.sessionId.strip(),
        eventType=raw.eventType,
        severity=raw.severity,
        description=raw.description.strip(),
        sourceSystem=raw.sourceSystem.strip(),
        evidenceOrigin=raw.evidenceOrigin,
        isDuplicate=bool(raw.isDuplicate),
        incidentId=raw.incidentId.strip() if raw.incidentId else None,
    )


def compute_severity(events: List[SecurityEvent]) -> Tuple[int, SeverityLevel]:
    if not events:
        return 0, "Low"
    weights: Dict[SeverityLevel, int] = {
        "Low": 15,
        "Medium": 40,
        "High": 72,
        "Critical": 92,
    }
    peak = max(weights[e.severity] for e in events)
    bonus = min(8, max(0, len(events) - 1) * 2)
    score = min(100, peak + bonus)
    if score >= 85:
        label: SeverityLevel = "Critical"
    elif score >= 65:
        label = "High"
    elif score >= 35:
        label = "Medium"
    else:
        label = "Low"
    return score, label


def compute_confidence(events: List[SecurityEvent]) -> Tuple[ConfidenceLevel, str]:
    unique_sources = len({e.sourceSystem for e in events})
    if unique_sources >= 3 and len(events) >= 4:
        return (
            "High",
            f"Corroborated across {unique_sources} distinct synthetic data sources ({len(events)} events).",
        )
    if unique_sources >= 2 or len(events) >= 2:
        return (
            "Medium",
            f"Partial corroboration across {unique_sources} source(s) ({len(events)} events).",
        )
    return (
        "Low",
        "Single isolated event; insufficient corroboration for automated adaptation.",
    )


def extract_threat_indicators(events: List[SecurityEvent]) -> List[str]:
    indicators: List[str] = []
    seen = set()
    for ev in sorted(events, key=lambda e: e.timestamp):
        candidates = [
            f"IP:{ev.sourceIp}",
            f"User:{ev.userId}",
            f"Device:{ev.deviceId}",
        ]
        if ev.eventType in ("suspicious_resource_access", "decoy_interaction", "abnormal_api_access"):
            candidates.append(f"Resource:{ev.destinationIp}")
        for item in candidates:
            if item not in seen:
                seen.add(item)
                indicators.append(item)
    return indicators


def build_attack_sequence(
    events: List[SecurityEvent],
    suspicion_score: int,
    band: str,
) -> List[AttackStep]:
    ordered = sorted(events, key=lambda e: e.timestamp)
    steps: List[AttackStep] = []
    for idx, ev in enumerate(ordered, start=1):
        steps.append(
            AttackStep(
                step=idx,
                timestamp=ev.timestamp,
                label=f"Observed {ev.eventType.replace('_', ' ')}",
                detail=f"[{ev.eventId}] {ev.description} (source: {ev.sourceSystem})",
                origin=ev.evidenceOrigin,
            )
        )
    if ordered:
        steps.append(
            AttackStep(
                step=len(steps) + 1,
                timestamp=ordered[-1].timestamp,
                label=f"Inferred SOC assessment ({band})",
                detail=(
                    f"Correlated {len(ordered)} unique synthetic event(s); "
                    f"experimental rule-based suspicion score {suspicion_score}/100 ({band})."
                ),
                origin="Inferred Conclusion",
            )
        )
    return steps


def build_recommendations(band: str, confidence: ConfidenceLevel) -> List[str]:
    recs = [
        "Verify synthetic alert context against user and device ownership before any containment.",
    ]
    if band == "Evaluate deception":
        recs.append("Suspicion >= 70: eligible for synthetic Graph B deception evaluation in Phase 5 (not executed in Phase 4).")
    elif band == "Investigate":
        recs.append("Suspicion 40-69: continue analyst triage and inspect correlated Graph A entities.")
    else:
        recs.append("Suspicion 0-39: continue passive monitoring for additional corroborating signals.")
    if confidence == "Low":
        recs.append("Evidence confidence is Low; await corroboration from additional telemetry sources.")
    return recs


class InvestigationStore:
    """In-memory demonstration store for events, incidents, Graph A, and audit logs."""

    def __init__(self, repo: Optional["SQLiteRepository"] = None) -> None:
        self.repo = repo
        self.events: List[SecurityEvent] = []
        self.event_index: Dict[str, SecurityEvent] = {}
        self.incidents: Dict[str, Incident] = {}
        self.graphs: Dict[str, GraphData] = {}
        self.audit_logs: List[AuditLog] = []
        self._audit_signatures: set[Tuple[str, str]] = set()
        self._incident_seq = 1000
        self._audit_seq = 0
        if self.repo is not None:
            self._load_from_repo()

    def _load_from_repo(self) -> None:
        assert self.repo is not None
        for ev_dict in self.repo.load_events():
            ev = SecurityEvent(**ev_dict)
            self.events.append(ev)
            if not ev.isDuplicate and ev.eventId not in self.event_index:
                self.event_index[ev.eventId] = ev
        for inc_dict in self.repo.load_incidents():
            inc = Incident(**inc_dict)
            self.incidents[inc.id] = inc
            try:
                num = int(inc.id.split("-")[-1])
                self._incident_seq = max(self._incident_seq, num)
            except ValueError:
                pass
        for inc_id, g_dict in self.repo.load_graphs_a().items():
            self.graphs[inc_id] = GraphData(**g_dict)
        for log_dict in self.repo.load_audit_logs():
            entry = AuditLog(**log_dict)
            self.audit_logs.append(entry)
            self._audit_signatures.add((entry.category, entry.description))
            try:
                num = int(entry.logId.split("-")[-1])
                self._audit_seq = max(self._audit_seq, num)
            except ValueError:
                pass

    def _record_audit(self, category: str, description: str, status: str = "Info") -> Optional[AuditLog]:
        """Record an audit log entry while preventing duplicate entries for identical state."""
        sig = (category, description)
        if sig in self._audit_signatures:
            return None
        self._audit_signatures.add(sig)
        self._audit_seq += 1
        entry = AuditLog(
            logId=f"AUD-{self._audit_seq:04d}",
            timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            category=category,
            description=description,
            status=status,  # type: ignore[arg-type]
        )
        self.audit_logs.insert(0, entry)
        if self.repo is not None:
            self.repo.save_audit_log(entry.model_dump())
        return entry

    def ingest_event(self, raw: SecurityEventInput) -> SecurityEvent:
        normalized = normalize_event(raw)
        if normalized.eventId in self.event_index:
            dup = normalized.model_copy(update={"isDuplicate": True})
            self.events.append(dup)
            if self.repo is not None:
                self.repo.save_event(dup.model_dump())
            self._record_audit(
                "Duplicate Detection",
                f"Duplicate event {dup.eventId} ignored during correlation.",
                "Warning",
            )
            return dup

        self.event_index[normalized.eventId] = normalized
        self.events.append(normalized)
        if self.repo is not None:
            self.repo.save_event(normalized.model_dump())
        self._record_audit(
            "Ingestion",
            f"Ingested synthetic event {normalized.eventId} ({normalized.eventType}).",
            "Success",
        )
        return normalized

    def ingest_batch(self, raw_events: List[SecurityEventInput]) -> Dict[str, int]:
        ingested = 0
        duplicates = 0
        for raw in raw_events:
            ev = self.ingest_event(raw)
            if ev.isDuplicate:
                duplicates += 1
            else:
                ingested += 1
        return {"ingested": ingested, "duplicates": duplicates, "total": len(raw_events)}

    def _find_matching_incident(
        self,
        ev: SecurityEvent,
        window_minutes: int,
    ) -> Tuple[Optional[Incident], List[str]]:
        ev_time = _parse_iso(ev.timestamp)
        best_inc: Optional[Incident] = None
        best_reasons: List[str] = []

        for inc in self.incidents.values():
            if inc.status == "Closed":
                continue
            inc_events = [self.event_index[eid] for eid in inc.alertIds if eid in self.event_index]
            if not inc_events:
                continue

            within_window = any(
                abs((ev_time - _parse_iso(other.timestamp)).total_seconds()) <= window_minutes * 60
                for other in inc_events
            )
            if not within_window:
                continue

            reasons: List[str] = []
            if ev.userId in inc.affectedUsers:
                reasons.append(f"Shared user ({ev.userId})")
            if ev.deviceId in inc.affectedDevices:
                reasons.append(f"Shared device ({ev.deviceId})")
            if ev.sourceIp in inc.relatedIps:
                reasons.append(f"Shared source IP ({ev.sourceIp})")
            if ev.sessionId in inc.relatedSessions:
                reasons.append(f"Shared session ({ev.sessionId})")

            if reasons and len(reasons) > len(best_reasons):
                best_inc = inc
                best_reasons = reasons

        return best_inc, best_reasons

    def _recompute_incident(self, inc: Incident, extra_reasons: List[str]) -> Incident:
        inc_events = [self.event_index[eid] for eid in inc.alertIds if eid in self.event_index]
        inc_events.sort(key=lambda e: e.timestamp)

        sev_score, sev_class = compute_severity(inc_events)
        susp = calculate_soc_suspicion(inc_events)
        conf_level, conf_reason = compute_confidence(inc_events)
        indicators = extract_threat_indicators(inc_events)
        attack_seq = build_attack_sequence(inc_events, susp.score, susp.band)
        recs = build_recommendations(susp.band, conf_level)

        reasons = list(inc.correlationReasons)
        for r in extra_reasons:
            if r not in reasons:
                reasons.append(r)
        if not reasons:
            reasons.append("Initial synthetic event cluster")

        users = sorted({e.userId for e in inc_events})
        devices = sorted({e.deviceId for e in inc_events})
        ips = sorted({e.sourceIp for e in inc_events})
        sessions = sorted({e.sessionId for e in inc_events})

        updated = inc.model_copy(
            update={
                "updatedAt": inc_events[-1].timestamp if inc_events else inc.updatedAt,
                "affectedUsers": users,
                "affectedDevices": devices,
                "relatedIps": ips,
                "relatedSessions": sessions,
                "correlationReasons": reasons,
                "severityScore": sev_score,
                "severityClass": sev_class,
                "suspicionScore": susp.score,
                "suspicionFactors": susp.factors,
                "evidenceConfidence": conf_level,
                "confidenceReason": conf_reason,
                "attackSequence": attack_seq,
                "threatIndicators": indicators,
                "recommendations": recs,
            }
        )
        self.incidents[updated.id] = updated
        self.graphs[updated.id] = build_graph_a(updated, inc_events)
        if self.repo is not None:
            self.repo.save_incident(updated.model_dump())
            self.repo.save_graph_a(updated.id, self.graphs[updated.id].model_dump())
        return updated

    def run_investigation(
        self,
        event_ids: Optional[List[str]] = None,
        correlation_window_minutes: int = 30,
    ) -> Dict[str, object]:
        target_ids = set(event_ids) if event_ids else None
        candidates = [
            ev
            for ev in sorted(self.events, key=lambda e: e.timestamp)
            if not ev.isDuplicate and (target_ids is None or ev.eventId in target_ids)
        ]

        created_ids: List[str] = []
        updated_ids: List[str] = []

        for ev in candidates:
            if ev.incidentId and ev.incidentId in self.incidents:
                inc = self.incidents[ev.incidentId]
                if ev.eventId not in inc.alertIds:
                    inc.alertIds.append(ev.eventId)
                    self._recompute_incident(inc, [])
                    if inc.id not in updated_ids and inc.id not in created_ids:
                        updated_ids.append(inc.id)
                continue

            matched, reasons = self._find_matching_incident(ev, correlation_window_minutes)
            if matched is not None:
                if ev.eventId not in matched.alertIds:
                    matched.alertIds.append(ev.eventId)
                ev.incidentId = matched.id
                self._recompute_incident(matched, reasons)
                if matched.id not in updated_ids and matched.id not in created_ids:
                    updated_ids.append(matched.id)
            else:
                self._incident_seq += 1
                new_id = f"INC-{self._incident_seq}"
                ev.incidentId = new_id
                new_inc = Incident(
                    id=new_id,
                    title=f"Correlated {ev.eventType.replace('_', ' ').title()} ({ev.userId})",
                    status="Open",
                    createdAt=ev.timestamp,
                    updatedAt=ev.timestamp,
                    alertIds=[ev.eventId],
                    affectedUsers=[ev.userId],
                    affectedDevices=[ev.deviceId],
                    relatedIps=[ev.sourceIp],
                    relatedSessions=[ev.sessionId],
                    correlationReasons=["Initial synthetic event cluster"],
                    severityScore=0,
                    severityClass="Low",
                    suspicionScore=0,
                    suspicionFactors=[],
                    evidenceConfidence="Low",
                    confidenceReason="",
                    attackSequence=[],
                    threatIndicators=[],
                    recommendations=[],
                )
                self.incidents[new_id] = new_inc
                self._recompute_incident(new_inc, [])
                created_ids.append(new_id)

        if created_ids or updated_ids:
            self._record_audit(
                "Investigation",
                f"Correlated {len(candidates)} event(s): created {len(created_ids)} incident(s), updated {len(updated_ids)} incident(s).",
                "Success",
            )

        return {
            "incidents": list(self.incidents.values()),
            "created": created_ids,
            "updated": updated_ids,
            "graphs": {k: v.model_dump() for k, v in self.graphs.items()},
        }

    def get_timeline(self, incident_id: str) -> Optional[List[TimelineItem]]:
        inc = self.incidents.get(incident_id)
        if not inc:
            return None
        items: List[TimelineItem] = []
        for eid in inc.alertIds:
            ev = self.event_index.get(eid)
            if not ev:
                continue
            items.append(
                TimelineItem(
                    id=f"tl-ev-{ev.eventId}",
                    incidentId=inc.id,
                    timestamp=ev.timestamp,
                    stage="Event / Alert",
                    title=f"{ev.eventId}: {ev.eventType.replace('_', ' ')}",
                    detail=ev.description,
                    origin=ev.evidenceOrigin,
                    severity=ev.severity,
                )
            )
        items.sort(key=lambda item: item.timestamp)
        return items

    def get_dashboard_summary(self) -> Dict[str, object]:
        all_incidents = list(self.incidents.values())
        unique_events = [e for e in self.events if not e.isDuplicate]
        return {
            "storageMode": "in-memory-demonstration-store",
            "totalEvents": len(unique_events),
            "duplicateEvents": sum(1 for e in self.events if e.isDuplicate),
            "correlatedAlerts": sum(1 for e in unique_events if e.incidentId),
            "activeIncidents": sum(1 for i in all_incidents if i.status != "Closed"),
            "openIncidents": sum(1 for i in all_incidents if i.status == "Open"),
            "criticalIncidents": sum(1 for i in all_incidents if i.severityClass == "Critical"),
            "highIncidents": sum(1 for i in all_incidents if i.severityClass == "High"),
            "suspiciousActivities": sum(
                1
                for e in unique_events
                if e.eventType
                in (
                    "failed_login",
                    "unfamiliar_login",
                    "abnormal_api_access",
                    "suspicious_resource_access",
                )
            ),
            "decoyInteractions": sum(1 for e in unique_events if e.eventType == "decoy_interaction"),
        }
