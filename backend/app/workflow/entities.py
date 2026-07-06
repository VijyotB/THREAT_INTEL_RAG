"""
Deterministic entity extraction from a natural-language query.

Kept rule-based (not LLM-based) intentionally: it's fast, free, and
100% reliable for well-formed identifiers (CVE IDs, ATT&CK technique
IDs, IOC formats) -- there's no reason to spend an LLM call recognizing
a regex-shaped token. This mirrors a cost-conscious pipeline design:
reserve the LLM for the genuinely generative steps (synthesis, report
writing) and use cheap deterministic code wherever regex/lookup will do.
"""
from __future__ import annotations

import re

from app.data.threat_actors import THREAT_ACTORS

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_TECHNIQUE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9\-]{0,62}(?:\.[a-z0-9][a-z0-9\-]{0,62})+\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)

_ACTOR_LOOKUP: dict[str, str] = {}
for _actor in THREAT_ACTORS:
    _ACTOR_LOOKUP[_actor["name"].lower()] = _actor["id"]
    for alias in _actor["aliases"]:
        _ACTOR_LOOKUP[alias.lower()] = _actor["id"]


def extract_cve_ids(query: str) -> list[str]:
    return sorted(set(m.upper() for m in _CVE_RE.findall(query)))


def extract_technique_ids(query: str) -> list[str]:
    return sorted(set(m.upper() for m in _TECHNIQUE_RE.findall(query)))


def extract_actor_ids(query: str) -> list[str]:
    lowered = query.lower()
    found = set()
    for name_or_alias, actor_id in _ACTOR_LOOKUP.items():
        if name_or_alias in lowered:
            found.add(actor_id)
    return sorted(found)


def extract_indicator_values(query: str) -> list[str]:
    values = set(_IPV4_RE.findall(query))
    values.update(_SHA256_RE.findall(query))
    # Domain regex is greedy enough to also match parts of CVE-like or
    # versioned tokens; only keep matches that contain a letter after
    # the last dot (a crude filter to avoid false positives like "2.5.33").
    for m in _DOMAIN_RE.findall(query):
        tld = m.rsplit(".", 1)[-1]
        if tld.isalpha():
            values.add(m)
    return sorted(values)
