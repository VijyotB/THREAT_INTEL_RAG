from app.workflow.entities import (
    extract_actor_ids,
    extract_cve_ids,
    extract_indicator_values,
    extract_technique_ids,
)
from app.workflow.intent import classify_intent


def test_extract_cve_ids_finds_and_normalizes():
    ids = extract_cve_ids("have we patched cve-2021-44228 yet?")
    assert ids == ["CVE-2021-44228"]


def test_extract_technique_ids_finds_multiple():
    ids = extract_technique_ids("we saw T1566 then T1003 and later t1560")
    assert ids == ["T1003", "T1560", "T1566"]


def test_extract_actor_ids_matches_alias():
    ids = extract_actor_ids("this looks like Cozy Bear activity")
    assert ids == ["G0016"]


def test_extract_actor_ids_matches_canonical_name():
    ids = extract_actor_ids("FIN7 has been linked to this campaign")
    assert ids == ["G0046"]


def test_extract_indicator_values_finds_ip_and_hash():
    query = "beaconing to 203.0.113.44 with payload hash a3f9e5c1d2b7e0f4a6c8d9b1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1"
    values = extract_indicator_values(query)
    assert "203.0.113.44" in values
    assert "a3f9e5c1d2b7e0f4a6c8d9b1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1" in values


def test_classify_intent_report_generation():
    assert classify_intent("Can you write a report on this incident?") == "report_generation"


def test_classify_intent_attack_mapping():
    assert classify_intent("map these techniques to known MITRE ATT&CK actors") == "attack_mapping"


def test_classify_intent_threat_hunting():
    assert classify_intent("we observed unusual beaconing on the finance VLAN") == "threat_hunting"


def test_classify_intent_vulnerability_analysis():
    assert classify_intent("how severe is this CVE and is it patched?") == "vulnerability_analysis"


def test_classify_intent_general_qa_fallback():
    assert classify_intent("hello there") == "general_qa"
