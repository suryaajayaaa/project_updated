from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from fastapi.testclient import TestClient
import jwt
import pytest
from main import app
import security.auth as auth_mod
from security.auth import FIREBASE_PROJECT_ID, SlidingWindowRateLimiter, verify_firebase_token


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


def _generate_test_rsa_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-firebase")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return key, pem


def test_cryptographic_jwt_verification_rejects_forged_and_expired(monkeypatch):
    key, pem = _generate_test_rsa_cert()
    other_key, _ = _generate_test_rsa_cert()
    monkeypatch.setattr(auth_mod, "_get_google_public_certs", lambda: {"kid-1": pem})

    now = int(datetime.now(timezone.utc).timestamp())
    valid_claims = {
        "aud": FIREBASE_PROJECT_ID,
        "iss": f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}",
        "sub": "uid-verified-1",
        "email": "analyst@example.com",
        "email_verified": True,
        "iat": now - 10,
        "exp": now + 300,
    }
    valid_token = jwt.encode(valid_claims, key, algorithm="RS256", headers={"kid": "kid-1"})
    ctx = verify_firebase_token(valid_token)
    assert ctx.uid == "uid-verified-1"
    assert ctx.email_verified is True

    # Forged signature (signed with wrong private key)
    forged_token = jwt.encode(valid_claims, other_key, algorithm="RS256", headers={"kid": "kid-1"})
    with pytest.raises(HTTPException) as exc:
        verify_firebase_token(forged_token)
    assert exc.value.status_code == 401

    # Expired token
    expired_claims = {**valid_claims, "exp": now - 60}
    expired_token = jwt.encode(expired_claims, key, algorithm="RS256", headers={"kid": "kid-1"})
    with pytest.raises(HTTPException) as exc:
        verify_firebase_token(expired_token)
    assert exc.value.status_code == 401

    # Unknown kid
    unknown_kid_token = jwt.encode(valid_claims, key, algorithm="RS256", headers={"kid": "kid-unknown"})
    with pytest.raises(HTTPException) as exc:
        verify_firebase_token(unknown_kid_token)
    assert exc.value.status_code == 401


def test_all_protected_endpoints_require_auth(monkeypatch):
    monkeypatch.setenv("FIREBASE_AUTH_REQUIRED", "true")
    client = TestClient(app)
    for method, path in [
        ("GET", "/api/dashboard/summary"),
        ("GET", "/api/events"),
        ("GET", "/api/incidents"),
        ("GET", "/api/audit/logs"),
        ("GET", "/api/deception/graph"),
        ("GET", "/api/deception/decisions"),
        ("GET", "/api/deception/snapshots"),
        ("GET", "/api/telemetry"),
        ("GET", "/api/simulation/scenarios"),
        ("GET", "/api/simulation/status"),
        ("GET", "/api/reports"),
        ("POST", "/api/simulation/reset"),
    ]:
        res = client.request(method, path)
        assert res.status_code == 401, f"{method} {path} returned {res.status_code}"


def test_user_isolation_and_scoped_reset(monkeypatch):
    key, pem = _generate_test_rsa_cert()
    monkeypatch.setenv("FIREBASE_AUTH_REQUIRED", "true")
    monkeypatch.setattr(auth_mod, "_get_google_public_certs", lambda: {"kid-1": pem})

    now = int(datetime.now(timezone.utc).timestamp())

    def _headers_for(uid: str):
        tok = jwt.encode(
            {
                "aud": FIREBASE_PROJECT_ID,
                "iss": f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}",
                "sub": uid,
                "email": f"{uid}@example.com",
                "email_verified": True,
                "iat": now - 10,
                "exp": now + 300,
            },
            key,
            algorithm="RS256",
            headers={"kid": "kid-1"},
        )
        return {"Authorization": f"Bearer {tok}"}

    client = TestClient(app)
    h_a = _headers_for("user-alpha")
    h_b = _headers_for("user-beta")

    # User A ingests a unique event
    ev = {
        "eventId": "EVT-ISO-ALPHA-1",
        "timestamp": "2026-12-29T05:00:00Z",
        "sourceIp": "203.0.113.55",
        "destinationIp": "10.0.0.5",
        "userId": "alpha.user",
        "deviceId": "DEV-A1",
        "sessionId": "SES-A1",
        "eventType": "failed_login",
        "severity": "High",
        "description": "Isolated test event for user alpha.",
        "sourceSystem": "Synthetic IdP",
    }
    res_post = client.post("/api/events", json=ev, headers=h_a)
    assert res_post.status_code == 201

    events_a = [e["eventId"] for e in client.get("/api/events", headers=h_a).json()]
    events_b = [e["eventId"] for e in client.get("/api/events", headers=h_b).json()]
    assert "EVT-ISO-ALPHA-1" in events_a
    assert "EVT-ISO-ALPHA-1" not in events_b

    # User B resetting their workspace does not affect User A
    res_reset_b = client.post("/api/simulation/reset", headers=h_b)
    assert res_reset_b.status_code == 200
    events_a_after = [e["eventId"] for e in client.get("/api/events", headers=h_a).json()]
    assert "EVT-ISO-ALPHA-1" in events_a_after
