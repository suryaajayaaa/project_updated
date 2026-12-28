# Adaptive Deception Mesh — Firestore Security Specification

## 1. Data Invariants
1. Every document under `/workspaces/{userId}/...` belongs strictly to `{userId}`, and `ownerId` must equal `request.auth.uid` on every read, list, create, update, and delete.
2. PII (`email`) is strictly isolated in `/users/{userId}/private/info` and is never exposed to other users.
3. All write operations require `request.auth != null` and `request.auth.token.email_verified == true`.
4. All IDs match `^[a-zA-Z0-9_\-]+$` and are bounded to 128 characters (or 64 characters for entity IDs).
5. Client-provided timestamps are never trusted; `createdAt` (on create) and `updatedAt` (on create/update) must equal `request.time`.
6. Users cannot self-assign admin or elevated roles; public profile `role` is restricted strictly to `"analyst"`.
7. Once a `savedIncident` reaches terminal status `"Closed"`, non-admin updates are rejected.
8. Audit logs, reports, and deception decisions are append-only (updates disallowed; owner may delete only their own records).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Cross-user incident read**: User B attempts `get` on `/workspaces/userA/savedIncidents/INC-1001` -> DENIED.
2. **Owner spoofing on create**: User A creates `/workspaces/userA/savedIncidents/INC-1002` with `ownerId: "userB"` -> DENIED.
3. **Unverified email spoof**: Authenticated user with `email_verified: false` creates `/workspaces/userA/settings/preferences` -> DENIED.
4. **Shadow field injection**: User A creates `/workspaces/userA/settings/preferences` with extra field `isAdmin: true` -> DENIED.
5. **ID poisoning**: User A writes to `/workspaces/userA/savedIncidents/` with a 500-char ID or invalid characters -> DENIED.
6. **Self-assigned role escalation**: User A creates `/users/userA/public/profile` with `role: "admin"` -> DENIED.
7. **PII cross-read**: User B attempts `get` on `/users/userA/private/info` -> DENIED.
8. **Blanket list scraping**: User B attempts `list` on `/workspaces/userA/reports` -> DENIED.
9. **Terminal state bypass**: User A attempts to update `status` from `"Closed"` back to `"Open"` -> DENIED.
10. **Timestamp forgery**: User A creates `/workspaces/userA/auditLogs/LOG-1` with a past `createdAt` timestamp -> DENIED.
11. **Value poisoning on update**: User A updates `severityScore` to `9999` or string `"high"` -> DENIED.
12. **Audit log tampering**: User A attempts `update` on `/workspaces/userA/auditLogs/LOG-1` -> DENIED.
