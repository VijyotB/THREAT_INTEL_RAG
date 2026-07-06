import pytest

from app.graph.loader import seed_graph
from app.graph.memory_store import InMemoryGraphStore


@pytest.fixture
def store():
    s = InMemoryGraphStore()
    seed_graph(s)
    return s


def test_graph_stats_reflect_seeded_data(store):
    stats = store.graph_stats()
    assert stats["CVE"] == 6
    assert stats["Actor"] == 3
    assert stats["Technique"] == 12


def test_actor_profile_returns_techniques_and_malware(store):
    profile = store.get_actor_profile("G0046")
    assert profile["actor"]["name"] == "FIN7"
    technique_ids = {t["id"] for t in profile["techniques"]}
    assert "T1566" in technique_ids
    assert any(m["name"] == "Carbanak" for m in profile["malware"])


def test_actor_profile_unknown_returns_none(store):
    assert store.get_actor_profile("G9999") is None


def test_vulnerability_context_links_campaign_and_actor(store):
    context = store.get_vulnerability_context("CVE-2023-34362")
    assert context["cve"]["title"].startswith("SQL Injection")
    actor_names = {a["name"] for a in context["actors"]}
    assert "FIN7" in actor_names


def test_find_actors_by_technique(store):
    actors = store.find_actors_by_technique("T1566")  # Phishing - used by all 3 seeded actors
    assert len(actors) == 3


def test_map_techniques_to_actors_ranks_best_match_first(store):
    ranked = store.map_techniques_to_actors(["T1566", "T1003", "T1560"])
    assert ranked[0]["actor"]["name"] == "FIN7"
    assert ranked[0]["match_count"] == 3
    assert ranked[0]["match_count"] >= ranked[1]["match_count"]


def test_map_techniques_to_actors_empty_when_no_overlap(store):
    ranked = store.map_techniques_to_actors(["T9999"])
    assert ranked == []


def test_resolve_indicator_returns_malware_and_actors(store):
    result = store.resolve_indicator("203.0.113.44")
    assert result["malware"]["name"] == "Cobalt Strike"
    actor_names = {a["name"] for a in result["actors"]}
    assert "APT29" in actor_names
    assert "Lazarus Group" in actor_names


def test_resolve_indicator_unknown_value_returns_none(store):
    assert store.resolve_indicator("not-a-real-indicator.example") is None


def test_technique_context_includes_tactic_and_detection_hint(store):
    context = store.get_technique_context("T1486")
    assert context["technique"]["name"] == "Data Encrypted for Impact"
    assert any(t["name"] == "Impact" for t in context["tactics"])
    assert "detection_hint" in context["technique"]
