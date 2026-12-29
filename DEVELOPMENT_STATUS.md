# Adaptive Deception Mesh (ADM) — Development Status

**Workspace:** `C:\Users\User\ADM-Development`  
**Branch:** `feature/fullstack`  
**Latest Confirmed Phase:** Phase 8 — Cloud Deployment Preparation (Ready for Render & Vercel Staging)

## Completed Tasks
- **Phases 1–7 (`b09ccd2` .. `531d97b`):** FastAPI backend, Graph A, Graph B, safety validation, decoy telemetry feedback loop, bounded simulation controller, SQLite persistence, and deterministic 17-section report engine.
- **Phase 8 (Deployment Preparation Completed):**
  - `backend/Dockerfile`, `backend/.dockerignore`, `backend/.env.example`, and `render.yaml` (free-tier Render Web Service).
  - `backend/main.py`: Dynamic `ALLOWED_ORIGINS`, Vercel preview regex (`https://project-updated.*\.vercel\.app`), and 1 MB request payload limit middleware.
  - `src/App.tsx`: `DEFAULT_SETTINGS.apiBaseUrl` reads `VITE_API_BASE_URL` (falls back to `http://127.0.0.1:8000`).
  - `backend/tests/test_deception.py`: Added `/api/simulation/reset` in `test_deception_api_endpoints` for clean test isolation.

## Pending User Dashboard Actions (Phase 8G)
1. Deploy `feature/fullstack` on **Render** (free tier) using `render.yaml` / `backend/Dockerfile`.
2. Set `VITE_API_BASE_URL` in **Vercel Preview** environment variables to the Render HTTPS URL.
3. Verify the Vercel Preview deployment against the live Render backend before any merge to `main`.

  - `backend/security/auth.py`: Firebase ID token verification (`FIREBASE_AUTH_REQUIRED`), verified-user reset guard (`require_verified_user`), and per-IP sliding-window rate limiter (`120/min`).
  - `backend/main.py`: Exact CORS origins (no wildcard regex), rate-limit & 1 MB payload middleware, and `storageWarning` in `/api/health` disclosing that Render's `/tmp/adm.db` is ephemeral.
  - `backend/tests/test_security.py`: Automated tests for `401` auth enforcement, exact CORS, and `429` rate limiting.

## Test Results
- Python `pytest`: **27/27 passed**.
- Frontend `tsc --noEmit`: **0 errors**.
- Frontend `vite build`: **succeeded**.

## Cloud Integration Fixes (`feature/fullstack`)
- `src/App.tsx`: `syncFromBackend` now fetches `/api/reports` alongside events, incidents, audit logs, deception decisions/snapshots, and telemetry so Backend Mode displays Python-generated reports (e.g., `RPT-PY-0001`) instead of stale Demo Mode reports.
- `src/App.tsx`: Cleared stale Backend Mode state on disconnect, restored Demo Mode seed reports on mode switch, and prevented Firestore Demo Mode records from overwriting Backend Mode state.
- `src/services/api.ts`: Added optional Firebase ID token (`Authorization: Bearer <token>`) forwarding in `createFastApiClient` and FastAPI `detail` error parsing in `requestJson`.

## Security Corrections (`feature/fullstack`)
- `backend/security/auth.py` & `backend/requirements.txt`: Implemented cryptographic RS256 Firebase ID token signature verification using `PyJWT[crypto]` and `cryptography` against Google's x509 public certificates (`GOOGLE_CERTS_URL`), rejecting forged, expired, or unknown-`kid` tokens.
- `backend/main.py`: Protected all investigation, deception, telemetry, simulation, report, and audit endpoints with `Depends(get_user_workspace)` (keeping only `/api/health` public) and enforced per-UID `UserWorkspace` and SQLite isolation, including UID-scoped `/api/simulation/reset`.
- `src/App.tsx` & `src/services/api.ts`: Passed `getAuthToken` to all `createFastApiClient` calls and added `isTrustedBackendUrl` so auth tokens are never sent to untrusted backend URLs.
- `backend/tests/test_security.py`: Added regression tests for RS256 signature verification, protected endpoint `401` enforcement, and per-user workspace isolation (30/30 backend tests passing).

## Phase 8D — Permanent Cloud Database Integration (`feature/fullstack`)
- `src/services/api.ts` & `backend/main.py`: Restricted `isTrustedBackendUrl` to exact `VITE_API_BASE_URL` origin (plus `localhost`/`127.0.0.1` only when `import.meta.env.DEV === true`), and hashed per-UID SQLite paths with SHA-256 to prevent workspace identifier collisions.
- `backend/db/firestore_repository.py`: Implemented `FirestoreRepository` compatible with `SQLiteRepository`, persisting events, incidents, Graph A, snapshots, decisions, telemetry, simulation runs, audit logs, and reports under `users/{uid}/adm_*`.
- `backend/main.py`: Added `ADM_STORAGE_MODE` (`sqlite` | `firestore`), explicit `503` failure when `firestore` is configured without credentials (no silent SQLite fallback), and `storageMode` reporting in `/api/health`.
- `render.yaml` & `backend/.env.example`: Documented `ADM_STORAGE_MODE`, `FIREBASE_AUTH_REQUIRED`, `FIREBASE_PROJECT_ID`, and secret `FIREBASE_SERVICE_ACCOUNT_JSON` (`sync: false`).
- `backend/tests/test_firestore_repository.py`: Added mocked Firestore persistence, recovery, user isolation, duplicate prevention, and `503` failure tests (**33/33** backend tests passing).
