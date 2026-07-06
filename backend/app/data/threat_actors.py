"""
Threat actor / malware / campaign relationship data used to populate
the knowledge graph. Actor and malware names mirror public MITRE
ATT&CK group entries (attack.mitre.org/groups) since that catalog
exists specifically for defensive threat-intel use; descriptions here
are brief paraphrased summaries, not reproductions of any single
source, and campaign entries are illustrative composites for the demo.
"""

THREAT_ACTORS = [
    {
        "id": "G0016",
        "name": "APT29",
        "aliases": ["Cozy Bear", "The Dukes"],
        "description": "A threat group attributed by multiple public reports to Russian state interests, known for long-running, stealthy espionage campaigns against government and think-tank targets.",
        "technique_ids": ["T1566", "T1059", "T1027", "T1071"],
        "malware_ids": ["S0154", "S0363"],
    },
    {
        "id": "G0046",
        "name": "FIN7",
        "aliases": ["Carbon Spider"],
        "description": "A financially motivated group publicly reported to target retail, restaurant, and hospitality sectors using point-of-sale malware and social-engineering-driven intrusions.",
        "technique_ids": ["T1566", "T1055", "T1003", "T1560"],
        "malware_ids": ["S0363"],
    },
    {
        "id": "G0032",
        "name": "Lazarus Group",
        "aliases": ["Hidden Cobra"],
        "description": "A group publicly attributed to North Korean state interests, associated with both destructive attacks and financially motivated cryptocurrency theft operations.",
        "technique_ids": ["T1566", "T1486", "T1041", "T1021"],
        "malware_ids": ["S0154"],
    },
]

MALWARE = [
    {
        "id": "S0154",
        "name": "Cobalt Strike",
        "type": "Commercial Red-Team Framework (Abused)",
        "description": "A legitimate adversary-emulation framework whose beacon payload is frequently abused by threat actors for post-exploitation command and control.",
        "technique_ids": ["T1055", "T1071", "T1041"],
    },
    {
        "id": "S0363",
        "name": "Carbanak",
        "type": "Backdoor",
        "description": "A backdoor historically used in financially motivated intrusions targeting banking and point-of-sale infrastructure.",
        "technique_ids": ["T1059", "T1003", "T1560"],
    },
]

# All IOCs below use RFC 5737 / RFC 6761 reserved documentation ranges
# and made-up hash values -- none correspond to real, currently active
# infrastructure. This mirrors how vendors publish "example" IOC
# formats in blog write-ups without disclosing operational indicators.
INDICATORS = [
    {
        "id": "IOC-0001",
        "type": "domain",
        "value": "update-service.example.com",
        "related_malware_id": "S0154",
        "confidence": "Medium",
        "first_seen": "2026-02-14",
    },
    {
        "id": "IOC-0002",
        "type": "ipv4",
        "value": "203.0.113.44",
        "related_malware_id": "S0154",
        "confidence": "High",
        "first_seen": "2026-02-15",
    },
    {
        "id": "IOC-0003",
        "type": "sha256",
        "value": "a3f9e5c1d2b7e0f4a6c8d9b1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1",
        "related_malware_id": "S0363",
        "confidence": "High",
        "first_seen": "2026-01-30",
    },
    {
        "id": "IOC-0004",
        "type": "domain",
        "value": "billing-verification.example.net",
        "related_malware_id": "S0363",
        "confidence": "Medium",
        "first_seen": "2026-03-02",
    },
]

CAMPAIGNS = [
    {
        "id": "CAMP-2026-01",
        "name": "Operation Quiet Ledger",
        "description": "An illustrative campaign in which phishing lures delivered a backdoor against financial-sector targets, followed by credential dumping and staged data exfiltration.",
        "actor_id": "G0046",
        "cve_ids": ["CVE-2023-34362"],
        "start_date": "2026-01-20",
    },
    {
        "id": "CAMP-2026-02",
        "name": "Operation Cold Relay",
        "description": "An illustrative espionage campaign combining spearphishing with living-off-the-land execution and long-dwell-time C2 beaconing.",
        "actor_id": "G0016",
        "cve_ids": ["CVE-2024-30112"],
        "start_date": "2026-02-05",
    },
]
