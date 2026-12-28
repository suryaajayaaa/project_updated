"""Rule-based SOC suspicion model (separate from backend/belief/suspicion.py)."""

from typing import List
from investigation.models import SecurityEvent, SocSuspicionResult, SuspicionFactor

SUSPICION_RULES = (
    ("f-fail", "Repeated authentication failures", "failed_login", 15, "authentication failure event(s) observed.", "No failed login events."),
    ("f-unfam", "Unfamiliar login", "unfamiliar_login", 15, "unfamiliar session origin(s) observed.", "No unfamiliar login events."),
    ("f-api", "Abnormal API activity", "abnormal_api_access", 20, "abnormal API access event(s) observed.", "No abnormal API calls."),
    ("f-res", "Suspicious resource access", "suspicious_resource_access", 25, "suspicious resource access event(s) observed.", "No restricted resource access."),
    ("f-decoy", "Simulated decoy interaction", "decoy_interaction", 25, "simulated decoy interaction(s) recorded.", "No decoy engagement."),
)


def classify_soc_suspicion(
    score: int,
    monitor_max: int = 39,
    investigate_max: int = 69,
) -> str:
    if score <= monitor_max:
        return "Monitor"
    if score <= investigate_max:
        return "Investigate"
    return "Evaluate deception"


def calculate_soc_suspicion(
    events: List[SecurityEvent],
    monitor_max: int = 39,
    investigate_max: int = 69,
) -> SocSuspicionResult:
    """Compute experimental rule-based SOC suspicion score from deduplicated events."""
    seen_ids = set()
    unique_events: List[SecurityEvent] = []
    for ev in events:
        if ev.isDuplicate or ev.eventId in seen_ids:
            continue
        seen_ids.add(ev.eventId)
        unique_events.append(ev)

    factors: List[SuspicionFactor] = []
    raw_score = 0
    for rule_id, label, event_type, weight, pos_msg, neg_msg in SUSPICION_RULES:
        count = sum(1 for e in unique_events if e.eventType == event_type)
        triggered = count > 0
        if triggered:
            raw_score += weight
        factors.append(
            SuspicionFactor(
                id=rule_id,
                label=label,
                weight=weight,
                triggered=triggered,
                evidenceCount=count,
                reason=f"{count} {pos_msg}" if triggered else neg_msg,
            )
        )

    score = min(100, raw_score)
    band = classify_soc_suspicion(score, monitor_max=monitor_max, investigate_max=investigate_max)
    return SocSuspicionResult(score=score, band=band, factors=factors)  # type: ignore[arg-type]
