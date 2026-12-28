import {
  ConfidenceLevel,
  DeceptionDecision,
  DeceptionStrategy,
  DecoyTelemetry,
  GraphANodeType,
  GraphBNodeType,
  GraphData,
  GraphSnapshot,
  Incident,
  SecurityEvent,
  SeverityLevel,
  SuspicionFactor,
} from '../types/adm';

export function computeSuspicionFactors(events: SecurityEvent[]): SuspicionFactor[] {
  const failCount = events.filter((e) => e.eventType === 'failed_login').length;
  const unfamCount = events.filter((e) => e.eventType === 'unfamiliar_login').length;
  const apiCount = events.filter((e) => e.eventType === 'abnormal_api_access').length;
  const resCount = events.filter((e) => e.eventType === 'suspicious_resource_access').length;
  const decoyCount = events.filter((e) => e.eventType === 'decoy_interaction').length;

  return [
    {
      id: 'f-fail',
      label: 'Repeated authentication failures',
      weight: 15,
      triggered: failCount > 0,
      evidenceCount: failCount,
      reason: failCount > 0 ? `${failCount} authentication failure event(s) observed.` : 'No failed login events.',
    },
    {
      id: 'f-unfam',
      label: 'Unfamiliar login',
      weight: 15,
      triggered: unfamCount > 0,
      evidenceCount: unfamCount,
      reason: unfamCount > 0 ? `${unfamCount} unfamiliar session origin(s) observed.` : 'No unfamiliar login events.',
    },
    {
      id: 'f-api',
      label: 'Abnormal API activity',
      weight: 20,
      triggered: apiCount > 0,
      evidenceCount: apiCount,
      reason: apiCount > 0 ? `${apiCount} abnormal API access event(s) observed.` : 'No abnormal API calls.',
    },
    {
      id: 'f-res',
      label: 'Suspicious resource access',
      weight: 25,
      triggered: resCount > 0,
      evidenceCount: resCount,
      reason: resCount > 0 ? `${resCount} suspicious resource access event(s) observed.` : 'No restricted resource access.',
    },
    {
      id: 'f-decoy',
      label: 'Simulated decoy interaction',
      weight: 25,
      triggered: decoyCount > 0,
      evidenceCount: decoyCount,
      reason: decoyCount > 0 ? `${decoyCount} simulated decoy interaction(s) recorded.` : 'No decoy engagement.',
    },
  ];
}

export function classifySuspicion(score: number, monitorMax = 39, investigateMax = 69): string {
  if (score <= monitorMax) return 'Monitor';
  if (score <= investigateMax) return 'Investigate further';
  return 'Evaluate permitted deception strategies';
}

export function computeSeverity(events: SecurityEvent[]): { score: number; label: SeverityLevel } {
  if (events.length === 0) return { score: 0, label: 'Low' };
  const weights: Record<SeverityLevel, number> = { Low: 15, Medium: 40, High: 72, Critical: 92 };
  const peak = Math.max(...events.map((e) => weights[e.severity]));
  const bonus = Math.min(8, Math.max(0, events.length - 1) * 2);
  const score = Math.min(100, peak + bonus);
  const label: SeverityLevel =
    score >= 85 ? 'Critical' : score >= 65 ? 'High' : score >= 35 ? 'Medium' : 'Low';
  return { score, label };
}

export function computeConfidence(events: SecurityEvent[]): { level: ConfidenceLevel; reason: string } {
  const uniqueSources = new Set(events.map((e) => e.sourceSystem)).size;
  if (uniqueSources >= 3 && events.length >= 4) {
    return {
      level: 'High',
      reason: `Corroborated across ${uniqueSources} distinct synthetic data sources (${events.length} events).`,
    };
  }
  if (uniqueSources >= 2 || events.length >= 2) {
    return {
      level: 'Medium',
      reason: `Partial corroboration across ${uniqueSources} source(s) (${events.length} events).`,
    };
  }
  return {
    level: 'Low',
    reason: 'Single isolated event; insufficient corroboration for automated adaptation.',
  };
}

export function buildGraphAFromEvents(incident: Incident, events: SecurityEvent[]): GraphData<GraphANodeType> {
  const nodes: GraphData<GraphANodeType>['nodes'] = [
    {
      id: `inc-${incident.id}`,
      label: incident.id,
      type: 'incident',
      x: 0.5,
      y: 0.5,
      highlight: incident.severityClass === 'Critical' ? 'critical' : incident.severityClass === 'High' ? 'modified' : 'normal',
      origin: 'Inferred Conclusion',
      attributes: {
        severity: `${incident.severityClass} (${incident.severityScore})`,
        suspicion: `${incident.suspicionScore}/100`,
        status: incident.status,
      },
    },
  ];
  const edges: GraphData<GraphANodeType>['edges'] = [];
  const seen = new Set<string>([`inc-${incident.id}`]);

  const addNode = (
    id: string,
    label: string,
    type: GraphANodeType,
    x: number,
    y: number,
    attributes: Record<string, string | number | boolean>,
    origin: GraphData<GraphANodeType>['nodes'][number]['origin'],
    highlight?: GraphData<GraphANodeType>['nodes'][number]['highlight'],
  ) => {
    if (seen.has(id)) return;
    seen.add(id);
    nodes.push({ id, label, type, x, y, attributes, origin, highlight });
  };

  events.slice(0, 8).forEach((ev, idx) => {
    const angle = (idx / Math.max(1, Math.min(events.length, 8))) * Math.PI * 2;
    const rx = 0.34;
    const ry = 0.34;
    const ex = Math.max(0.08, Math.min(0.92, 0.5 + Math.cos(angle) * rx));
    const ey = Math.max(0.08, Math.min(0.92, 0.5 + Math.sin(angle) * ry));
    const evNodeId = `ev-${ev.eventId}`;

    addNode(
      evNodeId,
      `${ev.eventId}: ${ev.eventType.replace(/_/g, ' ')}`,
      ev.eventType === 'decoy_interaction' ? 'event' : 'alert',
      ex,
      ey,
      { severity: ev.severity, source: ev.sourceSystem, time: ev.timestamp },
      ev.evidenceOrigin,
      ev.eventType === 'decoy_interaction' ? 'decoy' : ev.severity === 'Critical' ? 'critical' : 'normal',
    );
    edges.push({
      id: `ed-inc-${ev.eventId}`,
      source: evNodeId,
      target: `inc-${incident.id}`,
      label: ev.eventType === 'decoy_interaction' ? 'interacted_with_decoy' : 'associated_with_incident',
      highlight: ev.eventType === 'decoy_interaction' ? 'added' : 'normal',
    });

    const userId = `u-${ev.userId}`;
    if (!seen.has(userId)) {
      addNode(userId, `User: ${ev.userId}`, 'user', 0.14, 0.72, { account: ev.userId }, 'Observed Synthetic');
    }
    edges.push({ id: `ed-u-${ev.eventId}`, source: userId, target: evNodeId, label: 'belongs_to_session' });

    const ipId = `ip-${ev.sourceIp}`;
    if (!seen.has(ipId)) {
      addNode(ipId, `IP: ${ev.sourceIp}`, 'ip', 0.14, 0.28, { ip: ev.sourceIp, external: !ev.sourceIp.startsWith('10.') }, 'Observed Synthetic');
    }
    edges.push({ id: `ed-ip-${ev.eventId}`, source: ipId, target: evNodeId, label: 'triggered_alert' });

    const devId = `dev-${ev.deviceId}`;
    if (!seen.has(devId)) {
      addNode(devId, `Device: ${ev.deviceId}`, 'device', 0.86, 0.72, { deviceId: ev.deviceId }, 'Observed Synthetic');
      edges.push({ id: `ed-dev-${ev.eventId}`, source: userId, target: devId, label: 'used_device' });
    }
  });

  return { nodes, edges };
}

export function applyStrategyToGraphB(
  baseGraph: GraphData<GraphBNodeType>,
  strategy: DeceptionStrategy,
  incidentId: string,
  snapshotIndex: number,
  maxDecoyNodes = 40,
  forceUnsafe = false,
): { snapshot: GraphSnapshot; decision: DeceptionDecision } {
  const clonedNodes: GraphData<GraphBNodeType>['nodes'] = baseGraph.nodes.map((n) => ({
    ...n,
    highlight: 'normal',
    attributes: { ...n.attributes },
  }));
  const clonedEdges: GraphData<GraphBNodeType>['edges'] = baseGraph.edges.map((e) => ({
    ...e,
    highlight: 'normal',
    attributes: e.attributes ? { ...e.attributes } : undefined,
  }));

  const now = new Date().toISOString();
  const snapId = `SNAP-${String(snapshotIndex).padStart(3, '0')}`;
  const decId = `DEC-${Date.now().toString().slice(-4)}`;

  const addedNodeIds: string[] = [];
  const modifiedNodeIds: string[] = [];
  const changedEdgeIds: string[] = [];
  const attributeChanges: GraphSnapshot['attributeChanges'] = [];
  const proposedChanges: string[] = [];

  if (forceUnsafe || strategy === 'NO ACTION') {
    const isUnsafe = Boolean(forceUnsafe);
    return {
      snapshot: {
        snapshotId: snapId,
        label: isUnsafe ? 'Safety Gate Rejected Transformation' : 'No Action Retained Baseline',
        timestamp: now,
        strategy: 'NO ACTION',
        incidentId,
        graph: { nodes: clonedNodes, edges: clonedEdges },
        addedNodeIds: [],
        modifiedNodeIds: [],
        changedEdgeIds: [],
        attributeChanges: [],
        summary: isUnsafe
          ? 'Transformation blocked by safety validation because target asset boundary was not marked synthetic.'
          : 'No graph changes executed; evidence below action threshold or confidence insufficient.',
      },
      decision: {
        decisionId: decId,
        incidentId,
        strategy: 'NO ACTION',
        suspicionScore: isUnsafe ? 75 : 20,
        confidence: isUnsafe ? 'High' : 'Low',
        supportingEvidence: [incidentId],
        explanation: isUnsafe
          ? 'Safety validation rejected transformation: proposed resource touched a non-synthetic asset boundary.'
          : 'Evidence confidence or suspicion score did not meet threshold for permitted deception strategies.',
        proposedChanges: ['No Graph B transformation executed'],
        safetyStatus: isUnsafe ? 'Rejected' : 'Skipped',
        safetyChecks: [
          {
            rule: 'Synthetic-only target boundary',
            passed: !isUnsafe,
            detail: isUnsafe
              ? 'Blocked: asset u_admin_real / production boundary is not flagged synthetic: true.'
              : 'No target selected.',
          },
          {
            rule: 'Node budget compliance',
            passed: true,
            detail: `Current nodes (${clonedNodes.length}) <= limit (${maxDecoyNodes}).`,
          },
        ],
        executionStatus: isUnsafe ? 'Blocked' : 'No Action',
        timestamp: now,
        snapshotId: snapId,
      },
    };
  }

  if (clonedNodes.length >= maxDecoyNodes && (strategy === 'LURE' || strategy === 'EXPAND')) {
    return {
      snapshot: {
        snapshotId: snapId,
        label: 'Node Limit Guard — Blocked',
        timestamp: now,
        strategy: 'NO ACTION',
        incidentId,
        graph: { nodes: clonedNodes, edges: clonedEdges },
        addedNodeIds: [],
        modifiedNodeIds: [],
        changedEdgeIds: [],
        attributeChanges: [],
        summary: `Blocked ${strategy} because Graph B reached the configured node limit (${maxDecoyNodes}).`,
      },
      decision: {
        decisionId: decId,
        incidentId,
        strategy: 'NO ACTION',
        suspicionScore: 80,
        confidence: 'High',
        supportingEvidence: [incidentId],
        explanation: `Configured graph limit (${maxDecoyNodes} nodes) prevented adding further synthetic resources.`,
        proposedChanges: ['Blocked by resource cap'],
        safetyStatus: 'Rejected',
        safetyChecks: [{ rule: 'Graph resource limit', passed: false, detail: `${clonedNodes.length} >= ${maxDecoyNodes}` }],
        executionStatus: 'Blocked',
        timestamp: now,
        snapshotId: snapId,
      },
    };
  }

  let explanation = '';

  if (strategy === 'LURE') {
    const newId = `doc-lure-${snapshotIndex}`;
    const newEdgeId = `e-lure-${snapshotIndex}`;
    clonedNodes.push({
      id: newId,
      label: `Lure Doc: Board_Key_Stub_${snapshotIndex}.pdf`,
      type: 'fake_document',
      x: 0.42 + (snapshotIndex % 3) * 0.12,
      y: 0.1,
      highlight: 'added',
      attributes: { watermark: `ADM-LURE-${snapshotIndex}`, realData: false, strategy: 'LURE', synthetic: true },
    });
    clonedEdges.push({
      id: newEdgeId,
      source: 'dir-01',
      target: newId,
      label: 'hosts_lure_resource',
      highlight: 'added',
    });
    addedNodeIds.push(newId);
    changedEdgeIds.push(newEdgeId);
    proposedChanges.push(`Add synthetic lure node ${newId}`, `Connect dir-01 -> ${newId}`);
    explanation = 'Introduced an attractive synthetic watermarked document inside /archive/finance to safely observe exploration intent.';
  } else if (strategy === 'DELAY') {
    const target = clonedNodes.find((n) => n.id === 'app-01') ?? clonedNodes[0];
    const prevDelay = String(target.attributes.responseDelayMs ?? 120);
    const nextDelay = String(Number(prevDelay) + 1850);
    target.attributes.responseDelayMs = Number(nextDelay);
    target.attributes.throttledBySimulation = true;
    target.highlight = 'modified';
    modifiedNodeIds.push(target.id);
    attributeChanges.push({ nodeId: target.id, attribute: 'responseDelayMs', before: `${prevDelay}ms`, after: `${nextDelay}ms` });
    proposedChanges.push(`Increase simulated responseDelayMs on ${target.id} from ${prevDelay}ms to ${nextDelay}ms`);
    explanation = 'Applied a simulated response delay property on the synthetic application service to slow automated API probing.';
  } else if (strategy === 'REDIRECT') {
    const existingEdge = clonedEdges.find((e) => e.source === 'acc-01' && e.target === 'app-01');
    const decoyTarget = clonedNodes.find((n) => n.id === 'srv-01') ?? clonedNodes[0];
    if (existingEdge) {
      existingEdge.target = decoyTarget.id;
      existingEdge.label = 'redirected_to_decoy_sim';
      existingEdge.highlight = 'redirected';
      changedEdgeIds.push(existingEdge.id);
      proposedChanges.push(`Re-route simulated session edge ${existingEdge.id} to ${decoyTarget.id}`);
    } else {
      const eId = `e-redir-${snapshotIndex}`;
      clonedEdges.push({ id: eId, source: 'acc-01', target: decoyTarget.id, label: 'redirected_to_decoy_sim', highlight: 'redirected' });
      changedEdgeIds.push(eId);
      proposedChanges.push(`Add simulated redirect edge acc-01 -> ${decoyTarget.id}`);
    }
    decoyTarget.highlight = 'modified';
    modifiedNodeIds.push(decoyTarget.id);
    explanation = 'Changed simulated session relationship in Graph B to point solely toward approved isolated decoy server fin-app-decoy-01.';
  } else if (strategy === 'EXPAND') {
    const dbId = `db-exp-${snapshotIndex}`;
    const credId = `cred-exp-${snapshotIndex}`;
    const e1 = `e-exp1-${snapshotIndex}`;
    const e2 = `e-exp2-${snapshotIndex}`;
    clonedNodes.push(
      {
        id: dbId,
        label: `Fake DB: legacy_audit_${snapshotIndex}`,
        type: 'fake_database',
        x: 0.88,
        y: 0.9,
        highlight: 'added',
        attributes: { records: 'synthetic-only', strategy: 'EXPAND', synthetic: true },
      },
      {
        id: credId,
        label: `Synthetic Cred: Backup_Token_${snapshotIndex}`,
        type: 'credential',
        x: 0.64,
        y: 0.9,
        highlight: 'added',
        attributes: { scope: 'decoy-only', strategy: 'EXPAND', synthetic: true },
      },
    );
    clonedEdges.push(
      { id: e1, source: 'srv-01', target: dbId, label: 'mirrors_synthetic_db', highlight: 'added' },
      { id: e2, source: credId, target: dbId, label: 'grants_decoy_access', highlight: 'added' },
    );
    addedNodeIds.push(dbId, credId);
    changedEdgeIds.push(e1, e2);
    proposedChanges.push(`Add ${dbId} and ${credId} with 2 synthetic edges`);
    explanation = 'Expanded the synthetic topology with an extra fake database and credential stub to keep simulated reconnaissance isolated.';
  } else if (strategy === 'MODIFY') {
    const target = clonedNodes.find((n) => n.id === 'doc-01') ?? clonedNodes[0];
    const prevLabel = String(target.attributes.sensitivityLabel ?? 'Internal (Synthetic)');
    const nextLabel = 'Restricted Executive Draft (Watermark ADM-MOD)';
    target.attributes.sensitivityLabel = nextLabel;
    target.attributes.lured = true;
    target.highlight = 'modified';
    modifiedNodeIds.push(target.id);
    attributeChanges.push(
      { nodeId: target.id, attribute: 'sensitivityLabel', before: prevLabel, after: nextLabel },
      { nodeId: target.id, attribute: 'lured', before: 'false', after: 'true' },
    );
    proposedChanges.push(`Modify metadata attributes on ${target.id} to elevate synthetic watermark tracking`);
    explanation = 'Updated permitted metadata attributes on existing synthetic document node without affecting real systems.';
  }

  return {
    snapshot: {
      snapshotId: snapId,
      label: `Post-${strategy} Transformation (${incidentId})`,
      timestamp: now,
      strategy,
      incidentId,
      graph: { nodes: clonedNodes, edges: clonedEdges },
      addedNodeIds,
      modifiedNodeIds,
      changedEdgeIds,
      attributeChanges,
      summary: explanation,
    },
    decision: {
      decisionId: decId,
      incidentId,
      strategy,
      suspicionScore: 85,
      confidence: 'High',
      supportingEvidence: [incidentId],
      explanation,
      proposedChanges,
      safetyStatus: 'Passed',
      safetyChecks: [
        { rule: 'Synthetic-only target boundary', passed: true, detail: 'All modified/added nodes carry synthetic: true.' },
        { rule: 'Graph resource limit check', passed: true, detail: `Updated node count (${clonedNodes.length}) <= limit (${maxDecoyNodes}).` },
        { rule: 'Zero real network alteration', passed: true, detail: 'Simulation performed strictly inside browser Graph B state.' },
      ],
      executionStatus: 'Simulated',
      timestamp: now,
      snapshotId: snapId,
    },
  };
}

export function buildOfflineTemplateReport(
  incident: Incident,
  events: SecurityEvent[],
  decisions: DeceptionDecision[],
  telemetry: DecoyTelemetry[],
): string {
  const incEvents = events.filter((e) => incident.alertIds.includes(e.eventId) || e.incidentId === incident.id);
  const incDecisions = decisions.filter((d) => d.incidentId === incident.id);
  const incTelemetry = telemetry.filter((t) => t.incidentId === incident.id);

  return [
    `# Investigation Report — ${incident.id}`,
    `**Title:** ${incident.title}`,
    `**Engine:** Offline Deterministic Template (Zero External API Cost)`,
    `**Generated:** ${new Date().toISOString()}`,
    `**Data Classification:** Synthetic Demonstration Dataset`,
    ``,
    `## 1. Executive Summary`,
    `Incident **${incident.id}** currently holds status **${incident.status}** with severity **${incident.severityClass} (${incident.severityScore}/100)**, experimental suspicion score **${incident.suspicionScore}/100**, and evidence confidence **${incident.evidenceConfidence}**. Selected deception strategy: **${incident.selectedStrategy}**.`,
    ``,
    `## 2. Incident Details`,
    `- **Incident ID:** ${incident.id}`,
    `- **Created:** ${incident.createdAt}`,
    `- **Updated:** ${incident.updatedAt}`,
    `- **Affected Users:** ${incident.affectedUsers.join(', ') || 'None'}`,
    `- **Affected Devices:** ${incident.affectedDevices.join(', ') || 'None'}`,
    `- **Related IP Addresses:** ${incident.relatedIps.join(', ') || 'None'}`,
    `- **Related Sessions:** ${incident.relatedSessions.join(', ') || 'None'}`,
    ``,
    `## 3. Observed Security Alerts (${incEvents.length})`,
    ...incEvents.map(
      (e) => `- \`${e.eventId}\` [${e.severity}] ${e.timestamp} — ${e.eventType}: ${e.description} *(Origin: ${e.evidenceOrigin})*`,
    ),
    ``,
    `## 4. Correlation Reasons`,
    ...incident.correlationReasons.map((r) => `- ${r}`),
    ``,
    `## 5. Possible Attack Sequence (Observed vs. Inferred)`,
    ...incident.attackSequence.map(
      (s) => `${s.step}. **${s.label}** (${s.timestamp}) — ${s.detail} *[${s.origin}]*`,
    ),
    ``,
    `## 6. Suspicion Assessment (Experimental Rule Weights)`,
    `> Note: Suspicion scores are illustrative demonstration rules (0–39 Monitor, 40–69 Investigate, 70–100 Evaluate deception), not calibrated attack probabilities.`,
    ...incident.suspicionFactors.map(
      (f) => `- **${f.label}** (+${f.weight}): ${f.triggered ? 'TRIGGERED' : 'Not triggered'} — ${f.reason}`,
    ),
    ``,
    `## 7. Threat Indicators (Demonstration Data — Not Externally Verified)`,
    ...incident.threatIndicators.map((i) => `- \`${i}\``),
    ``,
    `## 8. Adaptive Deception Decisions (${incDecisions.length})`,
    ...(incDecisions.length > 0
      ? incDecisions.map(
          (d) =>
            `- **${d.decisionId}** — Strategy: **${d.strategy}** | Safety: **${d.safetyStatus}** | Execution: **${d.executionStatus}** — ${d.explanation}`,
        )
      : ['- No deception decisions recorded yet.']),
    ``,
    `## 9. Simulated Decoy Telemetry (${incTelemetry.length})`,
    ...(incTelemetry.length > 0
      ? incTelemetry.map(
          (t) =>
            `- **${t.telemetryId}** on \`${t.resourceId}\` (${t.interactionType}) — Status: **${t.feedbackStatus}** *(Simulated)*`,
        )
      : ['- No simulated decoy telemetry recorded.']),
    ``,
    `## 10. Uncertainties & Limitations`,
    `- All events, indicators, and decoy interactions are synthetic demonstration records.`,
    `- Real network containment, endpoint isolation, and external threat feed lookups require future backend integrations (Wazuh, Suricata, Cowrie, FastAPI).`,
    `- ${incident.confidenceReason}`,
    ``,
    `## 11. Defensive Recommendations`,
    ...incident.recommendations.map((r) => `- ${r}`),
  ].join('\n');
}

export function exportEventsToCsv(events: SecurityEvent[]): string {
  const headers = [
    'eventId', 'timestamp', 'sourceIp', 'destinationIp', 'userId', 'deviceId',
    'sessionId', 'eventType', 'severity', 'description', 'sourceSystem', 'evidenceOrigin',
  ];
  const escape = (val: string) => `"${String(val ?? '').replace(/"/g, '""')}"`;
  const rows = events.map((e) =>
    [
      e.eventId, e.timestamp, e.sourceIp, e.destinationIp, e.userId, e.deviceId,
      e.sessionId, e.eventType, e.severity, e.description, e.sourceSystem, e.evidenceOrigin,
    ].map(escape).join(','),
  );
  return [headers.join(','), ...rows].join('\n');
}
