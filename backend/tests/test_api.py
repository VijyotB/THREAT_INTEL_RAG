import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def test_health_endpoint(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["graph_stats"]["Actor"] == 3


def test_query_endpoint_vulnerability(client):
    r = client.post("/api/query", json={"query": "Tell me about CVE-2023-34362"})
    assert r.status_code == 200
    body = r.json()
    assert body["intent"] == "vulnerability_analysis"
    assert "CVE-2023-34362" in body["entities"]["cve_ids"]


def test_query_endpoint_rejects_short_query(client):
    r = client.post("/api/query", json={"query": "hi"})
    assert r.status_code == 422


def test_attack_mapping_endpoint(client):
    r = client.post("/api/graph/attack-mapping", json={"observed_technique_ids": ["T1566", "T1003", "T1560"]})
    assert r.status_code == 200
    body = r.json()
    assert body["ranked_matches"][0]["actor"]["name"] == "FIN7"
    assert body["ranked_matches"][0]["match_count"] == 3


def test_actor_profile_endpoint_found(client):
    r = client.get("/api/graph/actors/G0046")
    assert r.status_code == 200
    assert r.json()["actor"]["name"] == "FIN7"


def test_actor_profile_endpoint_not_found(client):
    r = client.get("/api/graph/actors/G9999")
    assert r.status_code == 404


def test_vulnerability_context_endpoint(client):
    r = client.get("/api/graph/vulnerabilities/CVE-2023-34362")
    assert r.status_code == 200
    assert "MOVEit" in r.json()["cve"]["title"]


def test_report_generation_endpoint(client):
    r = client.post("/api/reports/generate", json={"topic": "FIN7 threat actor profile"})
    assert r.status_code == 200
    body = r.json()
    assert body["report_markdown"] != ""
    assert "G0046" in body["sources"]["entities"]["actor_ids"]
