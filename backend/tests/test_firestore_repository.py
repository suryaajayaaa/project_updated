from fastapi.testclient import TestClient
from db.firestore_repository import FirestoreRepository
from main import _USER_WORKSPACES, app


class _FakeDocSnapshot:
    def __init__(self, doc_id, data, ref):
        self.id = doc_id
        self._data = data
        self.reference = ref

    def to_dict(self):
        return dict(self._data) if self._data is not None else None


class _FakeDocRef:
    def __init__(self, store, path):
        self._store = store
        self._path = path

    def set(self, data):
        self._store[self._path] = dict(data)

    def collection(self, name):
        return _FakeCollection(self._store, f"{self._path}/{name}")


class _FakeCollection:
    def __init__(self, store, prefix):
        self._store = store
        self._prefix = prefix
        self._limit = None
        self._where = None

    def document(self, doc_id):
        return _FakeDocRef(self._store, f"{self._prefix}/{doc_id}")

    def limit(self, n):
        c = _FakeCollection(self._store, self._prefix)
        c._limit = n
        c._where = self._where
        return c

    def where(self, field, op, value):
        c = _FakeCollection(self._store, self._prefix)
        c._limit = self._limit
        c._where = (field, op, value)
        return c

    def stream(self):
        prefix = f"{self._prefix}/"
        out = []
        for k, v in list(self._store.items()):
            if k.startswith(prefix) and "/" not in k[len(prefix) :]:
                if self._where:
                    field, op, val = self._where
                    if op == "==" and v.get(field) != val:
                        continue
                doc_id = k[len(prefix) :]
                out.append(_FakeDocSnapshot(doc_id, v, _FakeDocRef(self._store, k)))
                if self._limit and len(out) >= self._limit:
                    break
        return out


class _FakeBatch:
    def __init__(self, store):
        self._store = store
        self._deletes = []

    def delete(self, ref):
        self._deletes.append(ref._path)

    def commit(self):
        for p in self._deletes:
            self._store.pop(p, None)


class _FakeFirestoreClient:
    def __init__(self):
        self._store = {}

    def collection(self, name):
        return _FakeCollection(self._store, name)

    def batch(self):
        return _FakeBatch(self._store)


def test_firestore_repository_persistence_and_recovery():
    client = _FakeFirestoreClient()
    repo1 = FirestoreRepository(uid="uid-1", client=client)
    assert repo1.is_empty() is True
    assert repo1.get_schema_version() == 1

    repo1.save_event({"eventId": "EVT-1", "timestamp": "2026-12-29T01:00:00Z"})
    repo1.save_event({"eventId": "EVT-1", "timestamp": "2026-12-29T01:00:00Z"})  # duplicate
    repo1.save_incident({"id": "INC-1", "severityScore": 80})
    repo1.save_graph_a("INC-1", {"nodes": [{"id": "n1"}], "edges": []})
    repo1.save_snapshot({"snapshotId": "SNAP-1", "timestamp": "2026-12-29T01:01:00Z"})
    repo1.save_decision({"decisionId": "DEC-1", "timestamp": "2026-12-29T01:02:00Z"})
    repo1.save_telemetry({"telemetryId": "TEL-1", "timestamp": "2026-12-29T01:03:00Z"})
    repo1.save_audit_log({"logId": "LOG-1", "timestamp": "2026-12-29T01:04:00Z"})
    repo1.save_report({"reportId": "RPT-PY-0001", "incidentId": "INC-1", "createdAt": "2026-12-29T01:05:00Z"})

    # Simulate restart/redeployment recovery with a fresh repository instance
    repo2 = FirestoreRepository(uid="uid-1", client=client)
    assert repo2.is_empty() is False
    assert len(repo2.load_events()) == 1
    assert repo2.load_incidents()[0]["id"] == "INC-1"
    assert repo2.load_graphs_a()["INC-1"]["nodes"][0]["id"] == "n1"
    assert len(repo2.load_snapshots()) == 1
    assert len(repo2.load_decisions()) == 1
    assert len(repo2.load_telemetry()) == 1
    assert len(repo2.load_audit_logs()) == 1
    assert repo2.load_reports(incident_id="INC-1")[0]["reportId"] == "RPT-PY-0001"


def test_firestore_repository_user_isolation_and_reset():
    client = _FakeFirestoreClient()
    repo_a = FirestoreRepository(uid="uid-alpha", client=client)
    repo_b = FirestoreRepository(uid="uid-beta", client=client)

    repo_a.save_event({"eventId": "EVT-A", "timestamp": "2026-12-29T01:00:00Z"})
    repo_b.save_event({"eventId": "EVT-B", "timestamp": "2026-12-29T01:00:00Z"})

    assert [e["eventId"] for e in repo_a.load_events()] == ["EVT-A"]
    assert [e["eventId"] for e in repo_b.load_events()] == ["EVT-B"]

    repo_a.clear_all()
    assert repo_a.load_events() == []
    assert [e["eventId"] for e in repo_b.load_events()] == ["EVT-B"]


def test_firestore_mode_fails_explicitly_without_credentials(monkeypatch):
    _USER_WORKSPACES.clear()
    monkeypatch.setenv("ADM_STORAGE_MODE", "firestore")
    monkeypatch.delenv("FIREBASE_SERVICE_ACCOUNT_JSON", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("FIREBASE_AUTH_REQUIRED", "false")

    client = TestClient(app)
    res = client.get("/api/events")
    assert res.status_code == 503
    assert "Firestore storage unavailable" in res.json()["detail"]
    _USER_WORKSPACES.clear()
