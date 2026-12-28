import {
  AuditLog,
  DeceptionDecision,
  DecoyTelemetry,
  GraphANodeType,
  GraphBNodeType,
  GraphData,
  GraphSnapshot,
  Incident,
  SecurityEvent,
  SimulationScenario,
  ThreatIndicator,
} from '../types/adm';

export const INITIAL_EVENTS: SecurityEvent[] = [
  {
    eventId: 'EVT-9001',
    timestamp: '2026-12-28T04:02:11Z',
    sourceIp: '10.14.22.18',
    destinationIp: '10.10.1.5',
    userId: 'u_mpatel',
    deviceId: 'DEV-LT-402',
    sessionId: 'SES-2101',
    eventType: 'authentication_activity',
    severity: 'Low',
    description: 'Routine corporate SSO login from registered campus workstation.',
    sourceSystem: 'Identity Provider (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
  },
  {
    eventId: 'EVT-9002',
    timestamp: '2026-12-28T04:11:42Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.1.5',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3401',
    eventType: 'failed_login',
    severity: 'Medium',
    description: 'Repeated authentication failure (attempt 4 of 6) on finance SSO portal.',
    sourceSystem: 'Auth Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9003',
    timestamp: '2026-12-28T04:12:08Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.1.5',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3401',
    eventType: 'failed_login',
    severity: 'Medium',
    description: 'Repeated authentication failure (attempt 6 of 6) followed by password spray pattern.',
    sourceSystem: 'Auth Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9004',
    timestamp: '2026-12-28T04:14:55Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.1.5',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3402',
    eventType: 'unfamiliar_login',
    severity: 'High',
    description: 'Successful login from previously unseen external IP and unmanaged device profile.',
    sourceSystem: 'Identity Provider (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9005',
    timestamp: '2026-12-28T04:18:20Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.4.22',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3402',
    eventType: 'abnormal_api_access',
    severity: 'High',
    description: 'High-frequency enumeration calls to /api/v2/payroll/export outside business hours.',
    sourceSystem: 'API Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9006',
    timestamp: '2026-12-28T04:22:03Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.8.14',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3402',
    eventType: 'suspicious_resource_access',
    severity: 'Critical',
    description: 'Bulk read query targeting restricted HR archive directory Q4_Comp_Ledger.',
    sourceSystem: 'File Audit Sensor (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9007',
    timestamp: '2026-12-28T04:24:41Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.99.2.15',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3402',
    eventType: 'decoy_interaction',
    severity: 'Critical',
    description: 'Simulated session accessed synthetic lure document Finance_Audit_Key_Stub.pdf.',
    sourceSystem: 'ADM Decoy Sensor (Simulated)',
    evidenceOrigin: 'Simulated Decoy Telemetry',
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9008',
    timestamp: '2026-12-28T04:30:05Z',
    sourceIp: '203.0.113.45',
    destinationIp: '10.10.6.11',
    userId: 'svc_ingest',
    deviceId: 'DEV-SRV-119',
    sessionId: 'SES-4105',
    eventType: 'abnormal_api_access',
    severity: 'High',
    description: 'Unexpected token reuse on internal telemetry ingestion API from external CIDR.',
    sourceSystem: 'API Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-002',
  },
  {
    eventId: 'EVT-9009',
    timestamp: '2026-12-28T04:33:18Z',
    sourceIp: '203.0.113.45',
    destinationIp: '10.10.6.19',
    userId: 'svc_ingest',
    deviceId: 'DEV-SRV-119',
    sessionId: 'SES-4105',
    eventType: 'network_activity',
    severity: 'Medium',
    description: 'Outbound DNS tunneling heuristic triggered for unrecognized subdomain pattern.',
    sourceSystem: 'Network Firewall (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-002',
  },
  {
    eventId: 'EVT-9010',
    timestamp: '2026-12-28T04:37:44Z',
    sourceIp: '10.14.31.9',
    destinationIp: '10.10.2.8',
    userId: 'u_sdesai',
    deviceId: 'DEV-LT-207',
    sessionId: 'SES-4220',
    eventType: 'application_activity',
    severity: 'Low',
    description: 'Standard CI build artifact download by authorized engineering account.',
    sourceSystem: 'Endpoint Sensor (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
  },
  {
    eventId: 'EVT-9011',
    timestamp: '2026-12-28T04:41:09Z',
    sourceIp: '192.0.2.118',
    destinationIp: '10.10.1.5',
    userId: 'u_guest_temp',
    deviceId: 'DEV-EXT-512',
    sessionId: 'SES-4309',
    eventType: 'failed_login',
    severity: 'Medium',
    description: 'Three failed SSH login attempts against staging bastion host.',
    sourceSystem: 'Auth Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    incidentId: 'INC-2026-003',
  },
  {
    eventId: 'EVT-9012',
    timestamp: '2026-12-28T04:45:19Z',
    sourceIp: '10.14.12.54',
    destinationIp: '10.10.3.14',
    userId: 'u_mpatel',
    deviceId: 'DEV-LT-402',
    sessionId: 'SES-2101',
    eventType: 'network_activity',
    severity: 'Low',
    description: 'Scheduled backup verification traffic within approved VLAN segment.',
    sourceSystem: 'Network Firewall (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
  },
  {
    eventId: 'EVT-9013',
    timestamp: '2026-12-28T04:49:28Z',
    sourceIp: '198.51.100.74',
    destinationIp: '10.10.4.22',
    userId: 'u_rkumar',
    deviceId: 'DEV-EXT-881',
    sessionId: 'SES-3402',
    eventType: 'abnormal_api_access',
    severity: 'High',
    description: 'Duplicate retry burst detected against /api/v2/payroll/export endpoint.',
    sourceSystem: 'API Gateway (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
    isDuplicate: true,
    incidentId: 'INC-2026-001',
  },
  {
    eventId: 'EVT-9014',
    timestamp: '2026-12-28T04:55:02Z',
    sourceIp: '10.14.19.77',
    destinationIp: '10.10.5.3',
    userId: 'u_anair',
    deviceId: 'DEV-LT-311',
    sessionId: 'SES-4510',
    eventType: 'application_activity',
    severity: 'Low',
    description: 'Routine read-only dashboard query executed by analytics team.',
    sourceSystem: 'Web App Firewall (Synthetic)',
    evidenceOrigin: 'Observed Synthetic',
  },
];

export const INITIAL_BASELINE_GRAPH_B: GraphData<GraphBNodeType> = {
  nodes: [
    { id: 'emp-01', label: 'Synthetic Emp: R. Verma', type: 'employee', x: 0.1, y: 0.78, attributes: { department: 'Finance', accessTier: 'Standard', synthetic: true } },
    { id: 'acc-01', label: 'Fake Acct: fin_auditor_ro', type: 'fake_account', x: 0.28, y: 0.78, attributes: { privileged: false, mfaSimulated: true, synthetic: true } },
    { id: 'cred-01', label: 'Synthetic Cred: API Token Stub', type: 'credential', x: 0.28, y: 0.5, attributes: { scope: 'read-only-decoy', rotated: '2026-12-01', synthetic: true } },
    { id: 'app-01', label: 'Synthetic App: Finance Portal', type: 'application', x: 0.5, y: 0.65, attributes: { responseDelayMs: 120, exposed: 'internal', synthetic: true } },
    { id: 'srv-01', label: 'Decoy Server: fin-app-decoy-01', type: 'decoy_server', x: 0.72, y: 0.75, attributes: { vlan: 'isolated-99', responseDelayMs: 140, status: 'Active Decoy', synthetic: true } },
    { id: 'db-01', label: 'Fake DB: payroll_mirror_sim', type: 'fake_database', x: 0.9, y: 0.68, attributes: { records: 'synthetic-only', encrypted: true, synthetic: true } },
    { id: 'dev-01', label: 'Decoy Device: WS-DECOY-04', type: 'decoy_device', x: 0.12, y: 0.3, attributes: { os: 'Simulated Linux', sensor: 'enabled', synthetic: true } },
    { id: 'dir-01', label: 'Synthetic Dir: /archive/finance', type: 'directory', x: 0.52, y: 0.28, attributes: { sensitivityLabel: 'High (Synthetic)', files: 14, synthetic: true } },
    { id: 'doc-01', label: 'Fake Doc: Q3_Budget_Draft.xlsx', type: 'fake_document', x: 0.72, y: 0.26, attributes: { watermark: 'ADM-SYN-01', lured: false, synthetic: true } },
    { id: 'net-01', label: 'Synthetic NetSvc: decoy-proxy', type: 'network_service', x: 0.88, y: 0.3, attributes: { protocol: 'HTTPS', responseDelayMs: 85, isolated: true, synthetic: true } },
  ],
  edges: [
    { id: 'eb-1', source: 'emp-01', target: 'acc-01', label: 'owns_fake_account' },
    { id: 'eb-2', source: 'acc-01', target: 'cred-01', label: 'uses_synthetic_cred' },
    { id: 'eb-3', source: 'acc-01', target: 'app-01', label: 'authenticates_to' },
    { id: 'eb-4', source: 'app-01', target: 'srv-01', label: 'routes_simulation_to' },
    { id: 'eb-5', source: 'srv-01', target: 'db-01', label: 'queries_fake_db' },
    { id: 'eb-6', source: 'dev-01', target: 'app-01', label: 'connects_via_sim' },
    { id: 'eb-7', source: 'app-01', target: 'dir-01', label: 'indexes_directory' },
    { id: 'eb-8', source: 'dir-01', target: 'doc-01', label: 'contains_fake_doc' },
    { id: 'eb-9', source: 'srv-01', target: 'net-01', label: 'exposed_on_isolated_svc' },
  ],
};

export const INITIAL_GRAPH_B_SNAPSHOT_LURE: GraphSnapshot = {
  snapshotId: 'SNAP-002',
  label: 'Post-LURE Adaptation (INC-2026-001)',
  timestamp: '2026-12-28T04:23:10Z',
  strategy: 'LURE',
  incidentId: 'INC-2026-001',
  summary: 'Introduced synthetic lure document Finance_Audit_Key_Stub.pdf under /archive/finance to observe unauthorized exploration safely.',
  addedNodeIds: ['doc-lure-01'],
  modifiedNodeIds: [],
  changedEdgeIds: ['eb-lure-1'],
  attributeChanges: [],
  graph: {
    nodes: [
      ...INITIAL_BASELINE_GRAPH_B.nodes,
      {
        id: 'doc-lure-01',
        label: 'Lure Doc: Finance_Audit_Key_Stub.pdf',
        type: 'fake_document',
        x: 0.62,
        y: 0.08,
        highlight: 'added',
        attributes: {
          watermark: 'ADM-LURE-99',
          lured: true,
          realData: false,
          createdByStrategy: 'LURE',
          synthetic: true,
        },
      },
    ],
    edges: [
      ...INITIAL_BASELINE_GRAPH_B.edges,
      {
        id: 'eb-lure-1',
        source: 'dir-01',
        target: 'doc-lure-01',
        label: 'hosts_lure_resource',
        highlight: 'added',
      },
    ],
  },
};

export const INITIAL_BASELINE_SNAPSHOT: GraphSnapshot = {
  snapshotId: 'SNAP-001',
  label: 'Baseline Synthetic Environment',
  timestamp: '2026-12-28T04:00:00Z',
  strategy: 'BASELINE',
  incidentId: 'SYSTEM',
  summary: 'Initial isolated synthetic organizational environment (10 nodes, 9 relationships).',
  addedNodeIds: [],
  modifiedNodeIds: [],
  changedEdgeIds: [],
  attributeChanges: [],
  graph: INITIAL_BASELINE_GRAPH_B,
};

export const INITIAL_INCIDENTS: Incident[] = [
  {
    id: 'INC-2026-001',
    title: 'Possible Account Compromise & Restricted Archive Access',
    status: 'Investigating',
    createdAt: '2026-12-28T04:12:08Z',
    updatedAt: '2026-12-28T04:24:41Z',
    alertIds: ['EVT-9002', 'EVT-9003', 'EVT-9004', 'EVT-9005', 'EVT-9006', 'EVT-9007', 'EVT-9013'],
    affectedUsers: ['u_rkumar'],
    affectedDevices: ['DEV-EXT-881'],
    relatedIps: ['198.51.100.74', '10.10.1.5', '10.10.4.22', '10.10.8.14', '10.99.2.15'],
    relatedSessions: ['SES-3401', 'SES-3402'],
    correlationReasons: [
      'Shared source IP 198.51.100.74 across 7 events inside a 30-minute window',
      'Shared target account u_rkumar pivoting from failed logins to successful unfamiliar login',
      'Sequential escalation from API enumeration to restricted directory access and decoy document read',
    ],
    severityScore: 91,
    severityClass: 'Critical',
    suspicionScore: 100,
    suspicionFactors: [
      { id: 'f-fail', label: 'Repeated authentication failures', weight: 15, triggered: true, evidenceCount: 2, reason: 'Observed 6 failed attempts across EVT-9002 and EVT-9003.' },
      { id: 'f-unfam', label: 'Unfamiliar login', weight: 15, triggered: true, evidenceCount: 1, reason: 'Successful session SES-3402 from unmanaged device DEV-EXT-881.' },
      { id: 'f-api', label: 'Abnormal API activity', weight: 20, triggered: true, evidenceCount: 2, reason: 'High-frequency calls to /api/v2/payroll/export (EVT-9005, EVT-9013).' },
      { id: 'f-res', label: 'Suspicious resource access', weight: 25, triggered: true, evidenceCount: 1, reason: 'Bulk read query on Q4_Comp_Ledger archive (EVT-9006).' },
      { id: 'f-decoy', label: 'Simulated decoy interaction', weight: 25, triggered: true, evidenceCount: 1, reason: 'Simulated telemetry recorded read on Finance_Audit_Key_Stub.pdf (EVT-9007).' },
    ],
    evidenceConfidence: 'High',
    confidenceReason: 'Multiple independent synthetic sensor sources (Auth Gateway, API Gateway, File Audit, ADM Decoy Sensor) corroborate the same entity chain.',
    attackSequence: [
      { step: 1, timestamp: '04:11:42Z', label: 'Credential Stuffing / Repeated Failures', detail: 'Multiple failed login attempts against u_rkumar from 198.51.100.74.', origin: 'Observed Synthetic' },
      { step: 2, timestamp: '04:14:55Z', label: 'Unfamiliar Session Establishment', detail: 'Session SES-3402 established from unmanaged external device DEV-EXT-881.', origin: 'Observed Synthetic' },
      { step: 3, timestamp: '04:18:20Z', label: 'Abnormal API Enumeration', detail: 'Repeated requests targeting /api/v2/payroll/export outside normal hours.', origin: 'Observed Synthetic' },
      { step: 4, timestamp: '04:22:03Z', label: 'Restricted Archive Access', detail: 'Inferred lateral intent based on bulk query against Q4_Comp_Ledger.', origin: 'Inferred Conclusion' },
      { step: 5, timestamp: '04:24:41Z', label: 'Simulated Decoy Engagement', detail: 'SES-3402 accessed synthetic lure Finance_Audit_Key_Stub.pdf, reinforcing hypothesis.', origin: 'Simulated Decoy Telemetry' },
    ],
    threatIndicators: ['198.51.100.74', 'DEV-EXT-881', 'u_rkumar', '/api/v2/payroll/export', 'Finance_Audit_Key_Stub.pdf'],
    recommendations: [
      'Validate whether u_rkumar authorized login from 198.51.100.74 through out-of-band verification.',
      'Revoke active sessions SES-3401 and SES-3402 in the real identity provider if unauthorized.',
      'Enforce hardware-backed MFA and rate-limiting on /api/v2/payroll/export.',
      'Review Graph B simulated decoy telemetry separately from production audit logs.',
    ],
    analystNotes: 'High-priority hackathon demo incident showing complete Detect -> Investigate -> Adapt -> Telemetry -> Feedback loop.',
    selectedStrategy: 'LURE',
  },
  {
    id: 'INC-2026-002',
    title: 'Anomalous Service Account Token & Outbound DNS Heuristic',
    status: 'Open',
    createdAt: '2026-12-28T04:30:05Z',
    updatedAt: '2026-12-28T04:33:18Z',
    alertIds: ['EVT-9008', 'EVT-9009'],
    affectedUsers: ['svc_ingest'],
    affectedDevices: ['DEV-SRV-119'],
    relatedIps: ['203.0.113.45', '10.10.6.11', '10.10.6.19'],
    relatedSessions: ['SES-4105'],
    correlationReasons: [
      'Shared service account svc_ingest and session SES-4105 within 4-minute correlation window',
      'Source IP 203.0.113.45 linked to both token anomaly and DNS heuristic alert',
    ],
    severityScore: 68,
    severityClass: 'High',
    suspicionScore: 35,
    suspicionFactors: [
      { id: 'f-fail', label: 'Repeated authentication failures', weight: 15, triggered: false, evidenceCount: 0, reason: 'No authentication failures observed.' },
      { id: 'f-unfam', label: 'Unfamiliar login', weight: 15, triggered: true, evidenceCount: 1, reason: 'Token presented from unexpected external CIDR.' },
      { id: 'f-api', label: 'Abnormal API activity', weight: 20, triggered: true, evidenceCount: 1, reason: 'Unexpected API token reuse on ingestion route (EVT-9008).' },
      { id: 'f-res', label: 'Suspicious resource access', weight: 25, triggered: false, evidenceCount: 0, reason: 'No restricted file or database access observed.' },
      { id: 'f-decoy', label: 'Simulated decoy interaction', weight: 25, triggered: false, evidenceCount: 0, reason: 'No decoy telemetry recorded.' },
    ],
    evidenceConfidence: 'Medium',
    confidenceReason: 'Two synthetic sensors flagged suspicious behavior, but no direct resource exfiltration or decoy interaction has been observed yet.',
    attackSequence: [
      { step: 1, timestamp: '04:30:05Z', label: 'Unexpected Token Reuse', detail: 'svc_ingest token accepted from external IP 203.0.113.45.', origin: 'Observed Synthetic' },
      { step: 2, timestamp: '04:33:18Z', label: 'Possible DNS Signaling', detail: 'Inferred potential command channel based on subdomain entropy.', origin: 'Inferred Conclusion' },
    ],
    threatIndicators: ['203.0.113.45', 'svc_ingest', 'DEV-SRV-119'],
    recommendations: [
      'Monitor SES-4105 closely before activating synthetic deception transformations.',
      'Rotate svc_ingest API credentials in staging/production secrets manager.',
      'Inspect DNS resolver logs for matching subdomain queries.',
    ],
    analystNotes: 'Suspicion score below threshold (35/100); monitor state recommended.',
    selectedStrategy: 'NO ACTION',
  },
  {
    id: 'INC-2026-003',
    title: 'Low-Volume SSH Failed Logins on Staging Bastion',
    status: 'Open',
    createdAt: '2026-12-28T04:41:09Z',
    updatedAt: '2026-12-28T04:41:09Z',
    alertIds: ['EVT-9011'],
    affectedUsers: ['u_guest_temp'],
    affectedDevices: ['DEV-EXT-512'],
    relatedIps: ['192.0.2.118', '10.10.1.5'],
    relatedSessions: ['SES-4309'],
    correlationReasons: [
      'Single synthetic authentication sensor event grouped for analyst awareness',
    ],
    severityScore: 34,
    severityClass: 'Medium',
    suspicionScore: 15,
    suspicionFactors: [
      { id: 'f-fail', label: 'Repeated authentication failures', weight: 15, triggered: true, evidenceCount: 1, reason: 'Three failed SSH login attempts (EVT-9011).' },
      { id: 'f-unfam', label: 'Unfamiliar login', weight: 15, triggered: false, evidenceCount: 0, reason: 'No successful login occurred.' },
      { id: 'f-api', label: 'Abnormal API activity', weight: 20, triggered: false, evidenceCount: 0, reason: 'No API anomaly.' },
      { id: 'f-res', label: 'Suspicious resource access', weight: 25, triggered: false, evidenceCount: 0, reason: 'No resource access.' },
      { id: 'f-decoy', label: 'Simulated decoy interaction', weight: 25, triggered: false, evidenceCount: 0, reason: 'No decoy engagement.' },
    ],
    evidenceConfidence: 'Low',
    confidenceReason: 'Single isolated authentication alert; insufficient corroboration to infer an active intrusion.',
    attackSequence: [
      { step: 1, timestamp: '04:41:09Z', label: 'Unsuccessful SSH Probes', detail: 'Three failed attempts from 192.0.2.118 against u_guest_temp.', origin: 'Observed Synthetic' },
    ],
    threatIndicators: ['192.0.2.118', 'u_guest_temp'],
    recommendations: [
      'Continue passive monitoring; no deception change warranted.',
      'Confirm u_guest_temp remains disabled when not in scheduled use.',
    ],
    analystNotes: 'Demonstrates NO ACTION when evidence is insufficient.',
    selectedStrategy: 'NO ACTION',
  },
];

export const INITIAL_GRAPH_A_BY_INCIDENT: Record<string, GraphData<GraphANodeType>> = {
  'INC-2026-001': {
    nodes: [
      { id: 'inc-1', label: 'INC-2026-001', type: 'incident', x: 0.5, y: 0.5, highlight: 'critical', attributes: { severity: 'Critical (91)', suspicion: '100/100', status: 'Investigating' }, origin: 'Inferred Conclusion' },
      { id: 'usr-1', label: 'User: u_rkumar', type: 'user', x: 0.16, y: 0.72, attributes: { department: 'Finance', privilege: 'Standard' }, origin: 'Observed Synthetic' },
      { id: 'ip-1', label: 'IP: 198.51.100.74', type: 'ip', x: 0.16, y: 0.3, highlight: 'critical', attributes: { zone: 'External (RFC 5737)', events: 7 }, origin: 'Observed Synthetic' },
      { id: 'dev-1', label: 'Device: DEV-EXT-881', type: 'device', x: 0.32, y: 0.16, attributes: { managed: false, os: 'Unknown Client' }, origin: 'Observed Synthetic' },
      { id: 'ses-1', label: 'Session: SES-3402', type: 'session', x: 0.35, y: 0.62, attributes: { durationMin: 14, authMethod: 'Password SSO' }, origin: 'Observed Synthetic' },
      { id: 'alr-1', label: 'Alert: Failed Logins', type: 'alert', x: 0.32, y: 0.85, attributes: { events: 'EVT-9002, EVT-9003', severity: 'Medium' }, origin: 'Observed Synthetic' },
      { id: 'app-1', label: 'App: Payroll API v2', type: 'application', x: 0.68, y: 0.78, attributes: { endpoint: '/api/v2/payroll/export', status: '200 OK' }, origin: 'Observed Synthetic' },
      { id: 'prc-1', label: 'Proc: bulk_export.worker', type: 'process', x: 0.68, y: 0.45, attributes: { queriesPerMin: 142, baseline: 12 }, origin: 'Observed Synthetic' },
      { id: 'srv-1', label: 'Server: fin-archive-02', type: 'server', x: 0.85, y: 0.62, attributes: { vlan: 'Internal-8', role: 'File Archive' }, origin: 'Observed Synthetic' },
      { id: 'res-1', label: 'Resource: Q4_Comp_Ledger', type: 'resource', x: 0.86, y: 0.25, highlight: 'critical', attributes: { classification: 'Restricted', accessType: 'Bulk Read' }, origin: 'Observed Synthetic' },
      { id: 'ind-1', label: 'Indicator: Spray + Export', type: 'indicator', x: 0.5, y: 0.14, highlight: 'modified', attributes: { origin: 'Inferred Rule Match', demoOnly: true }, origin: 'Inferred Conclusion' },
      { id: 'evt-decoy', label: 'Decoy: Finance_Audit_Key_Stub.pdf', type: 'event', x: 0.5, y: 0.88, highlight: 'decoy', attributes: { telemetryId: 'TEL-5001', sensor: 'ADM Decoy Sensor' }, origin: 'Simulated Decoy Telemetry' },
    ],
    edges: [
      { id: 'ea-1', source: 'ip-1', target: 'alr-1', label: 'triggered_alert' },
      { id: 'ea-2', source: 'usr-1', target: 'ip-1', label: 'logged_in_from' },
      { id: 'ea-3', source: 'usr-1', target: 'dev-1', label: 'used_device' },
      { id: 'ea-4', source: 'usr-1', target: 'ses-1', label: 'belongs_to_session' },
      { id: 'ea-5', source: 'alr-1', target: 'inc-1', label: 'associated_with_incident' },
      { id: 'ea-6', source: 'ses-1', target: 'inc-1', label: 'related_evidence' },
      { id: 'ea-7', source: 'ses-1', target: 'app-1', label: 'communicated_with' },
      { id: 'ea-8', source: 'app-1', target: 'prc-1', label: 'occurred_before' },
      { id: 'ea-9', source: 'prc-1', target: 'srv-1', label: 'communicated_with' },
      { id: 'ea-10', source: 'srv-1', target: 'res-1', label: 'accessed_resource' },
      { id: 'ea-11', source: 'inc-1', target: 'ind-1', label: 'related_evidence' },
      { id: 'ea-12', source: 'ses-1', target: 'evt-decoy', label: 'interacted_with_decoy', highlight: 'redirected' },
      { id: 'ea-13', source: 'evt-decoy', target: 'inc-1', label: 'updated_evidence', highlight: 'added' },
    ],
  },
  'INC-2026-002': {
    nodes: [
      { id: 'inc-2', label: 'INC-2026-002', type: 'incident', x: 0.5, y: 0.5, highlight: 'modified', attributes: { severity: 'High (68)', suspicion: '35/100', status: 'Open' }, origin: 'Inferred Conclusion' },
      { id: 'usr-2', label: 'Service: svc_ingest', type: 'user', x: 0.2, y: 0.65, attributes: { type: 'Service Account', mfa: 'N/A' }, origin: 'Observed Synthetic' },
      { id: 'ip-2', label: 'IP: 203.0.113.45', type: 'ip', x: 0.2, y: 0.28, attributes: { zone: 'External (RFC 5737)' }, origin: 'Observed Synthetic' },
      { id: 'ses-2', label: 'Session: SES-4105', type: 'session', x: 0.42, y: 0.78, attributes: { origin: 'Token Reuse' }, origin: 'Observed Synthetic' },
      { id: 'srv-2', label: 'Server: DEV-SRV-119', type: 'server', x: 0.78, y: 0.65, attributes: { role: 'Telemetry Ingest' }, origin: 'Observed Synthetic' },
      { id: 'ind-2', label: 'Indicator: DNS Entropy', type: 'indicator', x: 0.78, y: 0.28, attributes: { verified: false }, origin: 'Inferred Conclusion' },
    ],
    edges: [
      { id: 'eb2-1', source: 'ip-2', target: 'usr-2', label: 'logged_in_from' },
      { id: 'eb2-2', source: 'usr-2', target: 'ses-2', label: 'belongs_to_session' },
      { id: 'eb2-3', source: 'ses-2', target: 'inc-2', label: 'associated_with_incident' },
      { id: 'eb2-4', source: 'inc-2', target: 'srv-2', label: 'communicated_with' },
      { id: 'eb2-5', source: 'srv-2', target: 'ind-2', label: 'related_evidence' },
    ],
  },
  'INC-2026-003': {
    nodes: [
      { id: 'inc-3', label: 'INC-2026-003', type: 'incident', x: 0.5, y: 0.5, attributes: { severity: 'Medium (34)', suspicion: '15/100', status: 'Open' }, origin: 'Inferred Conclusion' },
      { id: 'ip-3', label: 'IP: 192.0.2.118', type: 'ip', x: 0.22, y: 0.5, attributes: { zone: 'External (RFC 5737)' }, origin: 'Observed Synthetic' },
      { id: 'usr-3', label: 'User: u_guest_temp', type: 'user', x: 0.78, y: 0.5, attributes: { failedAttempts: 3 }, origin: 'Observed Synthetic' },
    ],
    edges: [
      { id: 'eb3-1', source: 'ip-3', target: 'inc-3', label: 'triggered_alert' },
      { id: 'eb3-2', source: 'inc-3', target: 'usr-3', label: 'associated_with_incident' },
    ],
  },
};

export const INITIAL_DECISIONS: DeceptionDecision[] = [
  {
    decisionId: 'DEC-3001',
    incidentId: 'INC-2026-001',
    strategy: 'LURE',
    suspicionScore: 100,
    confidence: 'High',
    supportingEvidence: ['EVT-9002', 'EVT-9003', 'EVT-9004', 'EVT-9005', 'EVT-9006'],
    explanation: 'Suspicion score (100/100) exceeds the 70-point experimental threshold with High evidence confidence. Introducing a synthetic finance document lure enables safe observation of archive exploration.',
    proposedChanges: ['Add fake_document node doc-lure-01 (Finance_Audit_Key_Stub.pdf)', 'Link dir-01 -> doc-lure-01 via hosts_lure_resource'],
    safetyStatus: 'Passed',
    safetyChecks: [
      { rule: 'Synthetic-only target boundary', passed: true, detail: 'Target directory dir-01 is flagged synthetic: true.' },
      { rule: 'Graph resource limit check', passed: true, detail: 'Graph B node count (11) remains below configured limit (40).' },
      { rule: 'No production credential exposure', passed: true, detail: 'Document metadata contains watermark ADM-LURE-99 only.' },
    ],
    executionStatus: 'Simulated',
    timestamp: '2026-12-28T04:23:10Z',
    snapshotId: 'SNAP-002',
  },
  {
    decisionId: 'DEC-3002',
    incidentId: 'INC-2026-002',
    strategy: 'NO ACTION',
    suspicionScore: 35,
    confidence: 'Medium',
    supportingEvidence: ['EVT-9008', 'EVT-9009'],
    explanation: 'Suspicion score (35/100) falls inside the 0–39 Monitor band. No permitted graph transformation executed.',
    proposedChanges: ['None — continue passive correlation'],
    safetyStatus: 'Skipped',
    safetyChecks: [
      { rule: 'Minimum suspicion threshold', passed: false, detail: '35 < 70 required for strategy evaluation.' },
    ],
    executionStatus: 'No Action',
    timestamp: '2026-12-28T04:34:00Z',
  },
  {
    decisionId: 'DEC-3003',
    incidentId: 'INC-2026-003',
    strategy: 'NO ACTION',
    suspicionScore: 15,
    confidence: 'Low',
    supportingEvidence: ['EVT-9011'],
    explanation: 'Evidence confidence is Low (single failed-login alert) and suspicion score is 15/100.',
    proposedChanges: ['None — retain baseline Graph B'],
    safetyStatus: 'Skipped',
    safetyChecks: [
      { rule: 'Minimum evidence confidence', passed: false, detail: 'Confidence Low is below Medium/High requirement.' },
    ],
    executionStatus: 'No Action',
    timestamp: '2026-12-28T04:42:00Z',
  },
];

export const INITIAL_TELEMETRY: DecoyTelemetry[] = [
  {
    telemetryId: 'TEL-5001',
    incidentId: 'INC-2026-001',
    resourceId: 'doc-lure-01 (Finance_Audit_Key_Stub.pdf)',
    sessionId: 'SES-3402',
    interactionType: 'Synthetic File Open & Metadata Read',
    associatedStrategy: 'LURE',
    timestamp: '2026-12-28T04:24:41Z',
    evidenceOrigin: 'Simulated Decoy Telemetry',
    feedbackStatus: 'Merged into Graph A',
    detail: 'Simulated read interaction matched watermark ADM-LURE-99 and appended event EVT-9007 back into Investigation Graph A.',
  },
];

export const INITIAL_THREAT_INTEL: ThreatIndicator[] = [
  {
    id: 'TI-01',
    value: '198.51.100.74',
    type: 'IP Address',
    classification: 'Suspicious',
    associatedIncidents: ['INC-2026-001'],
    source: 'Internal Synthetic Dataset (RFC 5737 TEST-NET-2)',
    supportingEvidence: 'Correlated across 7 synthetic events including failed logins, API burst, and archive read.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-02',
    value: '203.0.113.45',
    type: 'IP Address',
    classification: 'Observed Anomaly',
    associatedIncidents: ['INC-2026-002'],
    source: 'Internal Synthetic Dataset (RFC 5737 TEST-NET-3)',
    supportingEvidence: 'External CIDR presenting internal service token svc_ingest.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-03',
    value: '192.0.2.118',
    type: 'IP Address',
    classification: 'Observed Anomaly',
    associatedIncidents: ['INC-2026-003'],
    source: 'Internal Synthetic Dataset (RFC 5737 TEST-NET-1)',
    supportingEvidence: 'Three failed SSH login attempts against u_guest_temp.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-04',
    value: 'sim-cdn-check.example.invalid',
    type: 'Domain',
    classification: 'Observed Anomaly',
    associatedIncidents: ['INC-2026-002'],
    source: 'Synthetic DNS Heuristic Feed',
    supportingEvidence: 'Placeholder domain illustrating DNS entropy enrichment.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-05',
    value: 'https://finance-sim.example.invalid/api/v2/payroll/export',
    type: 'URL',
    classification: 'Suspicious',
    associatedIncidents: ['INC-2026-001'],
    source: 'Synthetic API Gateway Logs',
    supportingEvidence: 'Targeted by repeated abnormal API enumeration requests.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-06',
    value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    type: 'File Hash',
    classification: 'Decoy Trigger',
    associatedIncidents: ['INC-2026-001'],
    source: 'ADM Synthetic Watermark Registry',
    supportingEvidence: 'Placeholder SHA-256 hash representing Finance_Audit_Key_Stub.pdf decoy file.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-07',
    value: 'u_rkumar',
    type: 'User Account',
    classification: 'Suspicious',
    associatedIncidents: ['INC-2026-001'],
    source: 'Synthetic Identity Provider',
    supportingEvidence: 'Experienced repeated failures followed by unmanaged device login.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
  {
    id: 'TI-08',
    value: 'DEV-EXT-881',
    type: 'Device',
    classification: 'Suspicious',
    associatedIncidents: ['INC-2026-001'],
    source: 'Synthetic Endpoint Registry',
    supportingEvidence: 'Unmanaged external device fingerprint not enrolled in MDM.',
    demoLabel: 'Demonstration indicator — not externally verified',
  },
];

export const INITIAL_AUDIT_LOGS: AuditLog[] = [
  { logId: 'AUD-1001', timestamp: '2026-12-28T04:00:00Z', category: 'Environment', description: 'Baseline synthetic organizational Graph B initialized (10 nodes, 9 edges).', status: 'Success' },
  { logId: 'AUD-1002', timestamp: '2026-12-28T04:12:08Z', category: 'Ingestion', description: 'Loaded 14 synthetic multi-source security events (1 duplicate flagged).', status: 'Success' },
  { logId: 'AUD-1003', timestamp: '2026-12-28T04:22:15Z', category: 'Investigation', description: 'Correlated alerts into incident INC-2026-001 and built Graph A.', status: 'Success' },
  { logId: 'AUD-1004', timestamp: '2026-12-28T04:23:05Z', category: 'Safety Validation', description: 'Validated LURE transformation against synthetic-only boundary and node limit.', status: 'Success' },
  { logId: 'AUD-1005', timestamp: '2026-12-28T04:23:10Z', category: 'Graph Transformation', description: 'Executed simulated LURE strategy; snapshot SNAP-002 recorded.', status: 'Success' },
  { logId: 'AUD-1006', timestamp: '2026-12-28T04:24:41Z', category: 'Decoy Telemetry', description: 'Simulated telemetry TEL-5001 merged back into Investigation Graph A.', status: 'Info' },
  { logId: 'AUD-1007', timestamp: '2026-12-28T04:34:00Z', category: 'Decision Engine', description: 'INC-2026-002 evaluated at suspicion 35/100; selected NO ACTION.', status: 'Info' },
];

export const SIMULATION_SCENARIOS: SimulationScenario[] = [
  {
    id: 'scn-normal',
    name: '1. Normal user activity',
    description: 'Standard corporate SSO authentication and read-only dashboard query from managed hardware.',
    expectedOutcome: 'NO ACTION',
    expectedSafety: 'Skipped',
    events: [
      {
        eventId: 'SIM-101', timestamp: '2026-12-28T05:01:00Z', sourceIp: '10.14.20.44', destinationIp: '10.10.1.5',
        userId: 'u_mpatel', deviceId: 'DEV-LT-402', sessionId: 'SES-SIM-01', eventType: 'authentication_activity',
        severity: 'Low', description: 'Normal SSO sign-in from enrolled workstation.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-102', timestamp: '2026-12-28T05:03:00Z', sourceIp: '10.14.20.44', destinationIp: '10.10.5.3',
        userId: 'u_mpatel', deviceId: 'DEV-LT-402', sessionId: 'SES-SIM-01', eventType: 'application_activity',
        severity: 'Low', description: 'Routine read-only analytics view.', sourceSystem: 'Web App (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-auth-fail',
    name: '2. Repeated authentication failures',
    description: 'Burst of failed password attempts with no successful breach yet.',
    expectedOutcome: 'NO ACTION',
    expectedSafety: 'Skipped',
    events: [
      {
        eventId: 'SIM-201', timestamp: '2026-12-28T05:05:00Z', sourceIp: '198.51.100.12', destinationIp: '10.10.1.5',
        userId: 'u_ksharma', deviceId: 'DEV-EXT-201', sessionId: 'SES-SIM-02', eventType: 'failed_login',
        severity: 'Medium', description: 'Failed login burst (5 attempts in 90 seconds).', sourceSystem: 'Auth Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-compromise',
    name: '3. Possible account compromise',
    description: 'Failed logins followed by unfamiliar login, API enumeration, and restricted archive query.',
    expectedOutcome: 'LURE',
    expectedSafety: 'Passed',
    simulatedDecoyResource: 'doc-lure-01 (Finance_Audit_Key_Stub.pdf)',
    events: [
      {
        eventId: 'SIM-301', timestamp: '2026-12-28T05:08:00Z', sourceIp: '198.51.100.74', destinationIp: '10.10.1.5',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-881', sessionId: 'SES-SIM-03', eventType: 'failed_login',
        severity: 'Medium', description: 'Repeated authentication failures.', sourceSystem: 'Auth Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-302', timestamp: '2026-12-28T05:09:15Z', sourceIp: '198.51.100.74', destinationIp: '10.10.1.5',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-881', sessionId: 'SES-SIM-03', eventType: 'unfamiliar_login',
        severity: 'High', description: 'Successful login from unmanaged external device.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-303', timestamp: '2026-12-28T05:11:00Z', sourceIp: '198.51.100.74', destinationIp: '10.10.4.22',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-881', sessionId: 'SES-SIM-03', eventType: 'abnormal_api_access',
        severity: 'High', description: 'Abnormal API export enumeration.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-304', timestamp: '2026-12-28T05:12:30Z', sourceIp: '198.51.100.74', destinationIp: '10.10.8.14',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-881', sessionId: 'SES-SIM-03', eventType: 'suspicious_resource_access',
        severity: 'Critical', description: 'Suspicious bulk read against restricted archive.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-api',
    name: '4. Abnormal API activity',
    description: 'High-rate API probing against synthetic finance endpoint triggering simulated DELAY throttling.',
    expectedOutcome: 'DELAY',
    expectedSafety: 'Passed',
    simulatedDecoyResource: 'app-01 (Synthetic App: Finance Portal)',
    events: [
      {
        eventId: 'SIM-401', timestamp: '2026-12-28T05:14:00Z', sourceIp: '203.0.113.88', destinationIp: '10.10.4.22',
        userId: 'svc_sync', deviceId: 'DEV-EXT-409', sessionId: 'SES-SIM-04', eventType: 'failed_login',
        severity: 'Medium', description: 'Repeated invalid API key attempts.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-402', timestamp: '2026-12-28T05:15:10Z', sourceIp: '203.0.113.88', destinationIp: '10.10.4.22',
        userId: 'svc_sync', deviceId: 'DEV-EXT-409', sessionId: 'SES-SIM-04', eventType: 'unfamiliar_login',
        severity: 'High', description: 'Unfamiliar token source IP accepted.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-403', timestamp: '2026-12-28T05:16:05Z', sourceIp: '203.0.113.88', destinationIp: '10.10.4.22',
        userId: 'svc_sync', deviceId: 'DEV-EXT-409', sessionId: 'SES-SIM-04', eventType: 'abnormal_api_access',
        severity: 'High', description: 'Sustained API rate spike (480 req/min).', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-404', timestamp: '2026-12-28T05:17:00Z', sourceIp: '203.0.113.88', destinationIp: '10.10.8.14',
        userId: 'svc_sync', deviceId: 'DEV-EXT-409', sessionId: 'SES-SIM-04', eventType: 'suspicious_resource_access',
        severity: 'High', description: 'Automated scraping of payroll summary schema.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-resource',
    name: '5. Suspicious resource access',
    description: 'Unauthorized directory traversal attempting to reach sensitive archive, triggering REDIRECT.',
    expectedOutcome: 'REDIRECT',
    expectedSafety: 'Passed',
    simulatedDecoyResource: 'srv-01 (Decoy Server: fin-app-decoy-01)',
    events: [
      {
        eventId: 'SIM-501', timestamp: '2026-12-28T05:20:00Z', sourceIp: '198.51.100.99', destinationIp: '10.10.1.5',
        userId: 'u_contractor', deviceId: 'DEV-EXT-902', sessionId: 'SES-SIM-05', eventType: 'failed_login',
        severity: 'Medium', description: 'Repeated MFA retries from unknown IP.', sourceSystem: 'Auth Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-502', timestamp: '2026-12-28T05:21:00Z', sourceIp: '198.51.100.99', destinationIp: '10.10.1.5',
        userId: 'u_contractor', deviceId: 'DEV-EXT-902', sessionId: 'SES-SIM-05', eventType: 'unfamiliar_login',
        severity: 'High', description: 'Unfamiliar login outside authorized geo-region.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-503', timestamp: '2026-12-28T05:22:00Z', sourceIp: '198.51.100.99', destinationIp: '10.10.4.22',
        userId: 'u_contractor', deviceId: 'DEV-EXT-902', sessionId: 'SES-SIM-05', eventType: 'abnormal_api_access',
        severity: 'High', description: 'Privilege enumeration API calls.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-504', timestamp: '2026-12-28T05:23:00Z', sourceIp: '198.51.100.99', destinationIp: '10.10.8.14',
        userId: 'u_contractor', deviceId: 'DEV-EXT-902', sessionId: 'SES-SIM-05', eventType: 'suspicious_resource_access',
        severity: 'Critical', description: 'Attempted read of restricted vault backup path.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-expand',
    name: '6. Continued synthetic resource exploration',
    description: 'Sustained reconnaissance across synthetic directories triggering Graph B EXPAND strategy.',
    expectedOutcome: 'EXPAND',
    expectedSafety: 'Passed',
    simulatedDecoyResource: 'db-decoy-02 (Fake DB: legacy_audit_sim)',
    events: [
      {
        eventId: 'SIM-601', timestamp: '2026-12-28T05:25:00Z', sourceIp: '192.0.2.210', destinationIp: '10.10.1.5',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-711', sessionId: 'SES-SIM-06', eventType: 'unfamiliar_login',
        severity: 'High', description: 'Unfamiliar session origin.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-602', timestamp: '2026-12-28T05:26:00Z', sourceIp: '192.0.2.210', destinationIp: '10.10.4.22',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-711', sessionId: 'SES-SIM-06', eventType: 'abnormal_api_access',
        severity: 'High', description: 'Repeated schema discovery queries.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-603', timestamp: '2026-12-28T05:27:00Z', sourceIp: '192.0.2.210', destinationIp: '10.10.8.14',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-711', sessionId: 'SES-SIM-06', eventType: 'suspicious_resource_access',
        severity: 'High', description: 'Directory listing across 5 synthetic folders.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-604', timestamp: '2026-12-28T05:28:00Z', sourceIp: '192.0.2.210', destinationIp: '10.99.2.15',
        userId: 'u_rkumar', deviceId: 'DEV-EXT-711', sessionId: 'SES-SIM-06', eventType: 'decoy_interaction',
        severity: 'Critical', description: 'Probed existing synthetic directory decoy.', sourceSystem: 'ADM Decoy Sensor (Sim)', evidenceOrigin: 'Simulated Decoy Telemetry',
      },
    ],
  },
  {
    id: 'scn-decoy',
    name: '7. Simulated decoy interaction',
    description: 'Direct interaction with synthetic resource prompting MODIFY attribute adjustment and Graph A feedback.',
    expectedOutcome: 'MODIFY',
    expectedSafety: 'Passed',
    simulatedDecoyResource: 'doc-01 (Fake Doc: Q3_Budget_Draft.xlsx)',
    events: [
      {
        eventId: 'SIM-701', timestamp: '2026-12-28T05:30:00Z', sourceIp: '198.51.100.55', destinationIp: '10.10.4.22',
        userId: 'u_ext_probe', deviceId: 'DEV-EXT-650', sessionId: 'SES-SIM-07', eventType: 'abnormal_api_access',
        severity: 'High', description: 'API enumeration preceding document access.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-702', timestamp: '2026-12-28T05:31:00Z', sourceIp: '198.51.100.55', destinationIp: '10.10.8.14',
        userId: 'u_ext_probe', deviceId: 'DEV-EXT-650', sessionId: 'SES-SIM-07', eventType: 'suspicious_resource_access',
        severity: 'High', description: 'Suspicious read access pattern.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-703', timestamp: '2026-12-28T05:32:00Z', sourceIp: '198.51.100.55', destinationIp: '10.99.2.15',
        userId: 'u_ext_probe', deviceId: 'DEV-EXT-650', sessionId: 'SES-SIM-07', eventType: 'decoy_interaction',
        severity: 'Critical', description: 'Simulated download attempt on decoy file.', sourceSystem: 'ADM Decoy Sensor (Sim)', evidenceOrigin: 'Simulated Decoy Telemetry',
      },
    ],
  },
  {
    id: 'scn-insufficient',
    name: '8. Insufficient evidence',
    description: 'Single ambiguous alert demonstrating conservative NO ACTION decision logic.',
    expectedOutcome: 'NO ACTION',
    expectedSafety: 'Skipped',
    events: [
      {
        eventId: 'SIM-801', timestamp: '2026-12-28T05:35:00Z', sourceIp: '203.0.113.19', destinationIp: '10.10.1.5',
        userId: 'u_unknown', deviceId: 'DEV-EXT-100', sessionId: 'SES-SIM-08', eventType: 'network_activity',
        severity: 'Low', description: 'Single unrecognized port ping logged by perimeter firewall.', sourceSystem: 'Firewall (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
  {
    id: 'scn-unsafe',
    name: '9. Unsafe transformation rejection',
    description: 'High suspicion triggers a strategy evaluation, but safety validation blocks touching a non-synthetic target.',
    expectedOutcome: 'NO ACTION',
    expectedSafety: 'Rejected',
    forceUnsafe: true,
    events: [
      {
        eventId: 'SIM-901', timestamp: '2026-12-28T05:40:00Z', sourceIp: '198.51.100.240', destinationIp: '10.10.1.5',
        userId: 'u_admin_real', deviceId: 'DEV-EXT-999', sessionId: 'SES-SIM-09', eventType: 'failed_login',
        severity: 'High', description: 'Repeated failures targeting simulated production boundary.', sourceSystem: 'Auth Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-902', timestamp: '2026-12-28T05:41:00Z', sourceIp: '198.51.100.240', destinationIp: '10.10.1.5',
        userId: 'u_admin_real', deviceId: 'DEV-EXT-999', sessionId: 'SES-SIM-09', eventType: 'unfamiliar_login',
        severity: 'High', description: 'Unfamiliar login claim requiring safety gate check.', sourceSystem: 'Identity Provider (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-903', timestamp: '2026-12-28T05:42:00Z', sourceIp: '198.51.100.240', destinationIp: '10.10.4.22',
        userId: 'u_admin_real', deviceId: 'DEV-EXT-999', sessionId: 'SES-SIM-09', eventType: 'abnormal_api_access',
        severity: 'Critical', description: 'Abnormal API call near non-synthetic asset boundary.', sourceSystem: 'API Gateway (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
      {
        eventId: 'SIM-904', timestamp: '2026-12-28T05:43:00Z', sourceIp: '198.51.100.240', destinationIp: '10.10.8.14',
        userId: 'u_admin_real', deviceId: 'DEV-EXT-999', sessionId: 'SES-SIM-09', eventType: 'suspicious_resource_access',
        severity: 'Critical', description: 'Suspicious resource access triggering safety rejection test.', sourceSystem: 'File Audit Sensor (Sim)', evidenceOrigin: 'Observed Synthetic',
      },
    ],
  },
];

export const DEFAULT_ARCHITECTURE_SVG = `<svg viewBox="0 0 960 460" width="960" height="460" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Dual-Graph Adaptive Deception Mesh Architecture">
  <g id="layer-background" data-layer-name="Canvas Grid">
    <rect x="0" y="0" width="960" height="460" fill="#F8FAFC"/>
    <rect x="16" y="16" width="928" height="428" rx="6" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="1"/>
  </g>
  <g id="layer-ingestion" data-layer-name="Security Ingestion">
    <rect x="44" y="88" width="180" height="284" rx="4" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1"/>
    <text x="134" y="118" text-anchor="middle" font-family="Plus Jakarta Sans, sans-serif" font-size="13" font-weight="700" fill="#0F172A">Multi-Source Events</text>
    <rect x="64" y="138" width="140" height="38" rx="3" fill="#FFFFFF" stroke="#CBD5E1"/>
    <text x="134" y="161" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">Auth &amp; Identity Logs</text>
    <rect x="64" y="188" width="140" height="38" rx="3" fill="#FFFFFF" stroke="#CBD5E1"/>
    <text x="134" y="211" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">Network &amp; Firewall</text>
    <rect x="64" y="238" width="140" height="38" rx="3" fill="#FFFFFF" stroke="#CBD5E1"/>
    <text x="134" y="261" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">API &amp; App Activity</text>
    <rect x="64" y="288" width="140" height="38" rx="3" fill="#FFFFFF" stroke="#CBD5E1"/>
    <text x="134" y="311" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">Decoy Telemetry</text>
  </g>
  <g id="layer-graph-a" data-layer-name="Graph A — Investigation">
    <rect x="276" y="72" width="248" height="190" rx="4" fill="#EFF6FF" stroke="#2563EB" stroke-width="1.5"/>
    <text x="400" y="102" text-anchor="middle" font-family="Plus Jakarta Sans, sans-serif" font-size="14" font-weight="700" fill="#1E3A8A">Graph A: Investigation</text>
    <text x="400" y="122" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#1E40AF">Explains what happened</text>
    <circle cx="332" cy="176" r="18" fill="#FFFFFF" stroke="#2563EB" stroke-width="1.5"/>
    <text x="332" y="180" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#1E3A8A">User</text>
    <circle cx="400" cy="176" r="22" fill="#1D4ED8"/>
    <text x="400" y="180" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#FFFFFF">INC</text>
    <circle cx="468" cy="176" r="18" fill="#FFFFFF" stroke="#2563EB" stroke-width="1.5"/>
    <text x="468" y="180" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#1E3A8A">Asset</text>
    <line x1="350" y1="176" x2="378" y2="176" stroke="#2563EB" stroke-width="1.5"/>
    <line x1="422" y1="176" x2="450" y2="176" stroke="#2563EB" stroke-width="1.5"/>
    <text x="400" y="236" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">Correlation · Severity · Confidence</text>
  </g>
  <g id="layer-decision-engine" data-layer-name="Suspicion &amp; Safety Engine">
    <rect x="276" y="294" width="248" height="92" rx="4" fill="#0F172A" stroke="#0F172A"/>
    <text x="400" y="324" text-anchor="middle" font-family="Plus Jakarta Sans, sans-serif" font-size="13" font-weight="700" fill="#FFFFFF">Suspicion &amp; Decision Engine</text>
    <text x="400" y="346" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#CBD5E1">LURE · DELAY · REDIRECT · EXPAND · MODIFY</text>
    <text x="400" y="368" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="10" fill="#93C5FD">Safety Gate &amp; NO ACTION Fallback</text>
  </g>
  <g id="layer-graph-b" data-layer-name="Graph B — Deception Mesh">
    <rect x="576" y="72" width="336" height="190" rx="4" fill="#F0FDF4" stroke="#16A34A" stroke-width="1.5"/>
    <text x="744" y="102" text-anchor="middle" font-family="Plus Jakarta Sans, sans-serif" font-size="14" font-weight="700" fill="#14532D">Graph B: Adaptive Deception</text>
    <text x="744" y="122" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#166534">Synthetic isolated environment</text>
    <rect x="606" y="148" width="84" height="44" rx="3" fill="#FFFFFF" stroke="#16A34A"/>
    <text x="648" y="174" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#14532D">Decoy App</text>
    <rect x="704" y="148" width="84" height="44" rx="3" fill="#FFFFFF" stroke="#16A34A"/>
    <text x="746" y="174" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#14532D">Fake DB</text>
    <rect x="802" y="148" width="84" height="44" rx="3" fill="#DCFCE7" stroke="#15803D" stroke-dasharray="4 2"/>
    <text x="844" y="174" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9" fill="#14532D">Lure Doc</text>
    <text x="744" y="236" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#334155">Before / After Snapshot Diffs</text>
  </g>
  <g id="layer-reports" data-layer-name="Reports &amp; Audit">
    <rect x="576" y="294" width="336" height="92" rx="4" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>
    <text x="744" y="324" text-anchor="middle" font-family="Plus Jakarta Sans, sans-serif" font-size="13" font-weight="700" fill="#0F172A">Investigation Reports &amp; Audit</text>
    <text x="744" y="346" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="11" fill="#475569">Offline Template Engine · Optional Gemini Helium</text>
    <text x="744" y="368" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="10" fill="#64748B">Firestore Cloud Sync + Exportable Markdown</text>
  </g>
  <g id="layer-connectors" data-layer-name="Data Flow Arrows">
    <path d="M224 168 L276 168" stroke="#475569" stroke-width="1.5" fill="none"/>
    <path d="M400 262 L400 294" stroke="#475569" stroke-width="1.5" fill="none"/>
    <path d="M524 340 L576 168" stroke="#16A34A" stroke-width="1.5" stroke-dasharray="5 3" fill="none"/>
    <path d="M576 130 L524 130" stroke="#2563EB" stroke-width="1.5" fill="none"/>
    <path d="M744 262 L744 294" stroke="#475569" stroke-width="1.5" fill="none"/>
    <text x="550" y="122" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="9" fill="#2563EB">Feedback</text>
    <text x="550" y="256" text-anchor="middle" font-family="DM Sans, sans-serif" font-size="9" fill="#16A34A">Adapt</text>
  </g>
</svg>`;

export const ALL_50_FEATURES = [
  { id: 1, name: 'Multi-source security event collection', status: 'Demo UI Ready' },
  { id: 2, name: 'Automatic event normalization', status: 'Demo Logic Ready' },
  { id: 3, name: 'Synthetic security event generation', status: 'Demo Ready' },
  { id: 4, name: 'Automatic alert correlation', status: 'Demo Logic Ready' },
  { id: 5, name: 'Automatic incident grouping', status: 'Demo Logic Ready' },
  { id: 6, name: 'Security Investigation Graph (Graph A)', status: 'Interactive Ready' },
  { id: 7, name: 'Attack sequence reconstruction', status: 'Demo Logic Ready' },
  { id: 8, name: 'Automatic severity assessment', status: 'Demo Logic Ready' },
  { id: 9, name: 'Threat indicator extraction', status: 'Demo Ready' },
  { id: 10, name: 'Threat intelligence enrichment', status: 'Demo Labeled' },
  { id: 11, name: 'Incident timeline generation', status: 'Interactive Ready' },
  { id: 12, name: 'Evidence confidence assessment', status: 'Demo Logic Ready' },
  { id: 13, name: 'Synthetic organizational environment', status: 'Interactive Ready' },
  { id: 14, name: 'Adaptive Deception Graph (Graph B)', status: 'Interactive Ready' },
  { id: 15, name: 'Belief and suspicion engine', status: 'Interactive Ready' },
  { id: 16, name: 'Deception decision engine', status: 'Demo Logic Ready' },
  { id: 17, name: 'LURE strategy simulation', status: 'Interactive Ready' },
  { id: 18, name: 'DELAY strategy simulation', status: 'Interactive Ready' },
  { id: 19, name: 'REDIRECT strategy simulation', status: 'Interactive Ready' },
  { id: 20, name: 'EXPAND strategy simulation', status: 'Interactive Ready' },
  { id: 21, name: 'MODIFY strategy simulation', status: 'Interactive Ready' },
  { id: 22, name: 'Dynamic graph evolution', status: 'Interactive Ready' },
  { id: 23, name: 'Graph consistency and safety validation', status: 'Demo Logic Ready' },
  { id: 24, name: 'Decoy telemetry collection', status: 'Simulated Ready' },
  { id: 25, name: 'Continuous intelligence feedback loop', status: 'Simulated Ready' },
  { id: 26, name: 'AI-assisted investigation reports', status: 'Server Gemini Helium' },
  { id: 27, name: 'Explainable decision-making', status: 'Interactive Ready' },
  { id: 28, name: 'Investigation recommendations', status: 'Demo Ready' },
  { id: 29, name: 'Offline template report generation', status: 'Interactive Ready' },
  { id: 30, name: 'Centralized SOC dashboard', status: 'Interactive Ready' },
  { id: 31, name: 'Security alert monitoring', status: 'Interactive Ready' },
  { id: 32, name: 'Incident management', status: 'Firestore Synced' },
  { id: 33, name: 'Investigation graph visualization', status: 'Plotly.js Ready' },
  { id: 34, name: 'Deception graph visualization', status: 'Plotly.js Ready' },
  { id: 35, name: 'Attack sequence visualization', status: 'Interactive Ready' },
  { id: 36, name: 'Severity visualization', status: 'Plotly.js Ready' },
  { id: 37, name: 'Suspicion score visualization', status: 'Plotly.js Ready' },
  { id: 38, name: 'Before-and-after graph comparison', status: 'Interactive Ready' },
  { id: 39, name: 'Decision history', status: 'Firestore Synced' },
  { id: 40, name: 'Report viewing and export', status: 'Interactive Ready' },
  { id: 41, name: 'REST API integration readiness', status: '23 Endpoints Wired' },
  { id: 42, name: 'Persistent database integration readiness', status: 'Firestore Active' },
  { id: 43, name: 'Data validation', status: 'Client + Rules Active' },
  { id: 44, name: 'Duplicate event detection interface', status: 'Demo Ready' },
  { id: 45, name: 'Evidence provenance', status: 'Labeled Everywhere' },
  { id: 46, name: 'Audit logging', status: 'Firestore Synced' },
  { id: 47, name: 'Error handling', status: 'Interactive Ready' },
  { id: 48, name: 'Search and filtering', status: 'Interactive Ready' },
  { id: 49, name: 'Incident status tracking', status: 'Firestore Synced' },
  { id: 50, name: 'Demonstration mode', status: 'Active Default' },
];
