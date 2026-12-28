from fastapi.testclient import TestClient
from main import app
from security.auth import SlidingWindowRateLimiter


def test_auth_required_blocks_unauthenticated_requests(monkeypatch):
    monkeypatch.setenv("FIREBASE_AUTH_REQUIRED", "true")
    client = TestClient(app)

    # Health remains accessible with minimal disclosure
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["authRequired"] is True
    assert "ephemeral" in h.json()["storageWarning"]

    # Protected endpoints return 401 when unauthenticated
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.get("/api/events").status_code == 401
    assert client.post("/api/simulation/reset").status_code == 401


def test_exact_cors_origins_reject_unauthorized_origin():
    client = TestClient(app)
    ok = client.get("/api/health", headers={"Origin": "https://project-updated-three.vercel.app"})
    assert ok.headers.get("access-control-allow-origin") == "https://project-updated-three.vercel.app"

    blocked = client.get("/api/health", headers={"Origin": "https://evil.example.com"})
    assert blocked.headers.get("access-control-allow-origin") is None


def test_sliding_window_rate_limiter():
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("1.2.3.4") is True
    assert limiter.allow("1.2.3.4") is True
    assert limiter.allow("1.2.3.4") is False
