from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["version"] == "0.2.0"
    assert data["service"] == "adaptive-deception-mesh-backend"


def test_health_cors_headers():
    for origin in [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "https://project-updated-three.vercel.app",
    ]:
        response = client.get("/api/health", headers={"Origin": origin})
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == origin
