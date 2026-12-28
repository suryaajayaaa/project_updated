export type NavSection =
  | 'home'
  | 'overview'
  | 'alerts'
  | 'investigations'
  | 'graph-a'
  | 'deception-mesh'
  | 'strategy-monitor'
  | 'graph-comparison'
  | 'timeline'
  | 'telemetry'
  | 'threat-intel'
  | 'reports'
  | 'simulation'
  | 'audit-logs'
  | 'settings';

export type SeverityLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type IncidentStatus = 'Open' | 'Investigating' | 'Contained' | 'Closed';
export type ConfidenceLevel = 'Low' | 'Medium' | 'High';
export type EvidenceOrigin = 'Observed Synthetic' | 'Inferred Conclusion' | 'Simulated Decoy Telemetry';
export type DeceptionStrategy = 'LURE' | 'DELAY' | 'REDIRECT' | 'EXPAND' | 'MODIFY' | 'NO ACTION';
export type SafetyStatus = 'Passed' | 'Rejected' | 'Skipped';
export type AppMode = 'demo' | 'backend';

export type EventType =
  | 'authentication_activity'
  | 'failed_login'
  | 'unfamiliar_login'
  | 'network_activity'
  | 'application_activity'
  | 'abnormal_api_access'
  | 'suspicious_resource_access'
  | 'decoy_interaction';

export interface SecurityEvent {
  eventId: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  userId: string;
  deviceId: string;
  sessionId: string;
  eventType: EventType;
  severity: SeverityLevel;
  description: string;
  sourceSystem: string;
  evidenceOrigin: EvidenceOrigin;
  isDuplicate?: boolean;
  incidentId?: string;
}

export interface Incident {
  id: string;
  title: string;
  status: IncidentStatus;
  createdAt: string;
  updatedAt: string;
  alertIds: string[];
  affectedUsers: string[];
  affectedDevices: string[];
  relatedIps: string[];
  relatedSessions: string[];
  correlationReasons: string[];
  severityScore: number;
  severityClass: SeverityLevel;
  suspicionScore: number;
  suspicionFactors: SuspicionFactor[];
  evidenceConfidence: ConfidenceLevel;
  confidenceReason: string;
  attackSequence: AttackStep[];
  threatIndicators: string[];
  recommendations: string[];
  analystNotes: string;
  selectedStrategy: DeceptionStrategy;
}

export interface SuspicionFactor {
  id: string;
  label: string;
  weight: number;
  triggered: boolean;
  evidenceCount: number;
  reason: string;
}

export interface AttackStep {
  step: number;
  timestamp: string;
  label: string;
  detail: string;
  origin: EvidenceOrigin;
}

export type GraphANodeType =
  | 'event'
  | 'alert'
  | 'incident'
  | 'user'
  | 'ip'
  | 'device'
  | 'session'
  | 'application'
  | 'process'
  | 'server'
  | 'resource'
  | 'indicator';

export interface GraphNode<T extends string = string> {
  id: string;
  label: string;
  type: T;
  x: number;
  y: number;
  highlight?: 'added' | 'modified' | 'decoy' | 'critical' | 'normal';
  attributes: Record<string, string | number | boolean>;
  origin?: EvidenceOrigin;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  highlight?: 'added' | 'modified' | 'redirected' | 'normal';
  attributes?: Record<string, string | number | boolean>;
}

export interface GraphData<T extends string = string> {
  nodes: GraphNode<T>[];
  edges: GraphEdge[];
}

export type GraphBNodeType =
  | 'employee'
  | 'fake_account'
  | 'credential'
  | 'decoy_server'
  | 'fake_database'
  | 'application'
  | 'decoy_device'
  | 'fake_document'
  | 'directory'
  | 'network_service';

export interface GraphSnapshot {
  snapshotId: string;
  label: string;
  timestamp: string;
  strategy: DeceptionStrategy | 'BASELINE';
  incidentId: string;
  graph: GraphData<GraphBNodeType>;
  addedNodeIds: string[];
  modifiedNodeIds: string[];
  changedEdgeIds: string[];
  attributeChanges: {
    nodeId: string;
    attribute: string;
    before: string;
    after: string;
  }[];
  summary: string;
}

export interface DeceptionDecision {
  decisionId: string;
  incidentId: string;
  strategy: DeceptionStrategy;
  suspicionScore: number;
  confidence: ConfidenceLevel;
  supportingEvidence: string[];
  explanation: string;
  proposedChanges: string[];
  safetyStatus: SafetyStatus;
  safetyChecks: { rule: string; passed: boolean; detail: string }[];
  executionStatus: 'Simulated' | 'Blocked' | 'No Action';
  timestamp: string;
  snapshotId?: string;
}

export interface DecoyTelemetry {
  telemetryId: string;
  incidentId: string;
  resourceId: string;
  sessionId: string;
  interactionType: string;
  associatedStrategy: DeceptionStrategy;
  timestamp: string;
  evidenceOrigin: EvidenceOrigin;
  feedbackStatus: 'Pending Feedback' | 'Merged into Graph A';
  detail: string;
}

export interface ThreatIndicator {
  id: string;
  value: string;
  type: 'IP Address' | 'Domain' | 'URL' | 'File Hash' | 'User Account' | 'Device';
  classification: 'Suspicious' | 'Observed Anomaly' | 'Decoy Trigger' | 'Benign Reference';
  associatedIncidents: string[];
  source: string;
  supportingEvidence: string;
  demoLabel: string;
}

export interface InvestigationReport {
  reportId: string;
  incidentId: string;
  title: string;
  engine: 'offline-template' | 'gemini-helium';
  createdAt: string;
  summary: string;
  markdownContent: string;
}

export interface AuditLog {
  logId: string;
  timestamp: string;
  category: string;
  description: string;
  status: 'Success' | 'Warning' | 'Error' | 'Info';
}

export interface TimelineItem {
  id: string;
  incidentId: string;
  timestamp: string;
  stage: string;
  title: string;
  detail: string;
  origin: EvidenceOrigin;
  severity?: SeverityLevel;
}

export interface SimulationScenario {
  id: string;
  name: string;
  description: string;
  expectedOutcome: DeceptionStrategy;
  expectedSafety: SafetyStatus;
  events: SecurityEvent[];
  simulatedDecoyResource?: string;
  forceUnsafe?: boolean;
}

export interface AppSettings {
  theme: 'light' | 'dark';
  mode: AppMode;
  apiBaseUrl: string;
  correlationWindowMinutes: number;
  suspicionMonitorMax: number;
  suspicionInvestigateMax: number;
  maxDecoyNodes: number;
  maxFeedbackLoops: number;
}
