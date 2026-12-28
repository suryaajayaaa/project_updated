import {
  doc,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  collection,
  query,
  where,
  limit,
  orderBy,
  serverTimestamp,
  deleteDoc,
} from 'firebase/firestore';
import { User } from 'firebase/auth';
import { db, handleFirestoreError, OperationType } from './firebase';

const ID_PATTERN = /^[a-zA-Z0-9_-]+$/;

function sanitizeId(raw: string, fallbackPrefix: string, maxLen = 64): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, maxLen);
  return cleaned && ID_PATTERN.test(cleaned) ? cleaned : `${fallbackPrefix}-${Date.now()}`;
}

function clampString(raw: string, maxLen: number): string {
  return String(raw ?? '').slice(0, maxLen);
}

export interface PersistedPreferences {
  theme: 'light' | 'dark';
  mode: 'demo' | 'backend';
  apiBaseUrl: string;
  correlationWindowMinutes: number;
  suspicionMonitorMax: number;
  suspicionInvestigateMax: number;
  maxDecoyNodes: number;
  maxFeedbackLoops: number;
}

export interface PersistedIncident {
  incidentId: string;
  title: string;
  status: 'Open' | 'Investigating' | 'Contained' | 'Closed';
  severityScore: number;
  severityClass: 'Low' | 'Medium' | 'High' | 'Critical';
  suspicionScore: number;
  evidenceConfidence: 'Low' | 'Medium' | 'High';
  selectedStrategy: 'LURE' | 'DELAY' | 'REDIRECT' | 'EXPAND' | 'MODIFY' | 'NO ACTION';
  analystNotes: string;
}

export interface PersistedReport {
  reportId: string;
  incidentId: string;
  title: string;
  engine: 'offline-template' | 'gemini-helium';
  summary: string;
  markdownContent: string;
  createdAt?: string;
}

export interface PersistedDecision {
  decisionId: string;
  incidentId: string;
  strategy: 'LURE' | 'DELAY' | 'REDIRECT' | 'EXPAND' | 'MODIFY' | 'NO ACTION';
  suspicionScore: number;
  safetyStatus: 'Passed' | 'Rejected' | 'Skipped';
  explanation: string;
  executionStatus: 'Simulated' | 'Blocked' | 'No Action';
  createdAt?: string;
}

export interface PersistedAuditLog {
  logId: string;
  category: string;
  description: string;
  status: 'Success' | 'Warning' | 'Error' | 'Info';
  createdAt?: string;
}

export async function ensureUserProfiles(user: User): Promise<void> {
  if (!user.emailVerified) return;
  const uid = sanitizeId(user.uid, 'user', 128);
  const publicPath = `users/${uid}/public/profile`;
  const privatePath = `users/${uid}/private/info`;

  try {
    const pubRef = doc(db, 'users', uid, 'public', 'profile');
    const pubSnap = await getDoc(pubRef);
    const displayName = clampString(user.displayName || 'SOC Analyst', 120);
    if (!pubSnap.exists()) {
      await setDoc(pubRef, {
        uid,
        displayName,
        role: 'analyst',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, publicPath);
  }

  try {
    const privRef = doc(db, 'users', uid, 'private', 'info');
    const privSnap = await getDoc(privRef);
    if (!privSnap.exists() && user.email) {
      await setDoc(privRef, {
        uid,
        email: clampString(user.email, 254),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, privatePath);
  }
}

export async function loadUserPreferences(uid: string): Promise<PersistedPreferences | null> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const path = `workspaces/${safeUid}/settings/preferences`;
  try {
    const snap = await getDoc(doc(db, 'workspaces', safeUid, 'settings', 'preferences'));
    if (!snap.exists()) return null;
    const d = snap.data();
    return {
      theme: d.theme === 'dark' ? 'dark' : 'light',
      mode: d.mode === 'backend' ? 'backend' : 'demo',
      apiBaseUrl: typeof d.apiBaseUrl === 'string' ? d.apiBaseUrl : 'http://127.0.0.1:8000',
      correlationWindowMinutes: Number(d.correlationWindowMinutes) || 30,
      suspicionMonitorMax: Number(d.suspicionMonitorMax) || 39,
      suspicionInvestigateMax: Number(d.suspicionInvestigateMax) || 69,
      maxDecoyNodes: Number(d.maxDecoyNodes) || 40,
      maxFeedbackLoops: Number(d.maxFeedbackLoops) || 5,
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, path);
  }
}

export async function saveUserPreferences(uid: string, prefs: PersistedPreferences): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const path = `workspaces/${safeUid}/settings/preferences`;
  const monitorMax = Math.min(100, Math.max(0, Math.round(prefs.suspicionMonitorMax)));
  const investigateMax = Math.min(100, Math.max(monitorMax, Math.round(prefs.suspicionInvestigateMax)));
  const ref = doc(db, 'workspaces', safeUid, 'settings', 'preferences');
  try {
    const snap = await getDoc(ref);
    const payload = {
      theme: prefs.theme,
      mode: prefs.mode,
      apiBaseUrl: clampString(prefs.apiBaseUrl, 256),
      correlationWindowMinutes: Math.min(1440, Math.max(1, Math.round(prefs.correlationWindowMinutes))),
      suspicionMonitorMax: monitorMax,
      suspicionInvestigateMax: investigateMax,
      maxDecoyNodes: Math.min(200, Math.max(1, Math.round(prefs.maxDecoyNodes))),
      maxFeedbackLoops: Math.min(20, Math.max(1, Math.round(prefs.maxFeedbackLoops))),
      updatedAt: serverTimestamp(),
    };
    if (!snap.exists()) {
      await setDoc(ref, {
        ownerId: safeUid,
        ...payload,
        createdAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, payload);
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function saveIncidentRecord(uid: string, incident: PersistedIncident): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const safeId = sanitizeId(incident.incidentId, 'INC', 64);
  const path = `workspaces/${safeUid}/savedIncidents/${safeId}`;
  const ref = doc(db, 'workspaces', safeUid, 'savedIncidents', safeId);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      await setDoc(ref, {
        ownerId: safeUid,
        incidentId: safeId,
        title: clampString(incident.title || 'Untitled Incident', 200),
        status: incident.status,
        severityScore: Math.min(100, Math.max(0, Math.round(incident.severityScore))),
        severityClass: incident.severityClass,
        suspicionScore: Math.min(100, Math.max(0, Math.round(incident.suspicionScore))),
        evidenceConfidence: incident.evidenceConfidence,
        selectedStrategy: incident.selectedStrategy,
        analystNotes: clampString(incident.analystNotes, 4000),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        status: incident.status,
        severityScore: Math.min(100, Math.max(0, Math.round(incident.severityScore))),
        severityClass: incident.severityClass,
        suspicionScore: Math.min(100, Math.max(0, Math.round(incident.suspicionScore))),
        evidenceConfidence: incident.evidenceConfidence,
        selectedStrategy: incident.selectedStrategy,
        analystNotes: clampString(incident.analystNotes, 4000),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function loadSavedIncidents(uid: string): Promise<PersistedIncident[]> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const path = `workspaces/${safeUid}/savedIncidents`;
  try {
    const q = query(
      collection(db, 'workspaces', safeUid, 'savedIncidents'),
      where('ownerId', '==', safeUid),
      limit(50),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as PersistedIncident);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function saveReportRecord(uid: string, report: PersistedReport): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const safeId = sanitizeId(report.reportId, 'RPT', 64);
  const safeIncId = sanitizeId(report.incidentId, 'INC', 64);
  const path = `workspaces/${safeUid}/reports/${safeId}`;
  try {
    await setDoc(doc(db, 'workspaces', safeUid, 'reports', safeId), {
      ownerId: safeUid,
      reportId: safeId,
      incidentId: safeIncId,
      title: clampString(report.title || 'Investigation Report', 200),
      engine: report.engine,
      summary: clampString(report.summary || 'Summary unavailable', 1000),
      markdownContent: clampString(report.markdownContent || 'No report content.', 40000),
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function loadSavedReports(uid: string): Promise<PersistedReport[]> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const path = `workspaces/${safeUid}/reports`;
  try {
    const q = query(
      collection(db, 'workspaces', safeUid, 'reports'),
      where('ownerId', '==', safeUid),
      orderBy('createdAt', 'desc'),
      limit(25),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        reportId: data.reportId,
        incidentId: data.incidentId,
        title: data.title,
        engine: data.engine,
        summary: data.summary,
        markdownContent: data.markdownContent,
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : undefined,
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function deleteReportRecord(uid: string, reportId: string): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const safeId = sanitizeId(reportId, 'RPT', 64);
  const path = `workspaces/${safeUid}/reports/${safeId}`;
  try {
    await deleteDoc(doc(db, 'workspaces', safeUid, 'reports', safeId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function saveDecisionRecord(uid: string, decision: PersistedDecision): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const safeId = sanitizeId(decision.decisionId, 'DEC', 64);
  const safeIncId = sanitizeId(decision.incidentId, 'INC', 64);
  const path = `workspaces/${safeUid}/decisions/${safeId}`;
  try {
    await setDoc(doc(db, 'workspaces', safeUid, 'decisions', safeId), {
      ownerId: safeUid,
      decisionId: safeId,
      incidentId: safeIncId,
      strategy: decision.strategy,
      suspicionScore: Math.min(100, Math.max(0, Math.round(decision.suspicionScore))),
      safetyStatus: decision.safetyStatus,
      explanation: clampString(decision.explanation || 'Evaluated by rule engine', 1000),
      executionStatus: decision.executionStatus,
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function saveAuditLogRecord(uid: string, log: PersistedAuditLog): Promise<void> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const safeId = sanitizeId(log.logId, 'AUD', 64);
  const path = `workspaces/${safeUid}/auditLogs/${safeId}`;
  try {
    await setDoc(doc(db, 'workspaces', safeUid, 'auditLogs', safeId), {
      ownerId: safeUid,
      logId: safeId,
      category: clampString(log.category || 'System', 64),
      description: clampString(log.description || 'Action recorded', 500),
      status: log.status,
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function loadSavedAuditLogs(uid: string): Promise<PersistedAuditLog[]> {
  const safeUid = sanitizeId(uid, 'user', 128);
  const path = `workspaces/${safeUid}/auditLogs`;
  try {
    const q = query(
      collection(db, 'workspaces', safeUid, 'auditLogs'),
      where('ownerId', '==', safeUid),
      orderBy('createdAt', 'desc'),
      limit(50),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        logId: data.logId,
        category: data.category,
        description: data.description,
        status: data.status,
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : undefined,
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}
