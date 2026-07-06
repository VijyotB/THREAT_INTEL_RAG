"""
Lightweight, deterministic intent classifier. Kept rule-based for the
same cost/latency reasons as entities.py -- classifying into four
coarse buckets from keyword signals doesn't need an LLM call, and
being deterministic makes the routing behavior easy to unit test.
"""
from __future__ import annotations

_REPORT_KEYWORDS = ("report", "write up", "summarize for leadership", "executive summary")
_ATTACK_MAPPING_KEYWORDS = ("map", "mitre", "att&ck", "attack pattern", "technique", "ttp", "ttps")
_HUNTING_KEYWORDS = ("hunt", "observed", "we saw", "detected", "beaconing", "seen in our", "ioc", "indicator")
_VULN_KEYWORDS = ("cve", "vulnerability", "vulnerable", "patch", "exploit", "cvss")


def classify_intent(query: str) -> str:
    lowered = query.lower()

    if any(k in lowered for k in _REPORT_KEYWORDS):
        return "report_generation"
    if any(k in lowered for k in _ATTACK_MAPPING_KEYWORDS):
        return "attack_mapping"
    if any(k in lowered for k in _HUNTING_KEYWORDS):
        return "threat_hunting"
    if any(k in lowered for k in _VULN_KEYWORDS):
        return "vulnerability_analysis"
    return "general_qa"
