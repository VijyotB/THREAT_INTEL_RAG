"""
Flattens structured threat-intel records into text documents suitable
for vector indexing. Each document keeps a reference back to its
source record type/id so retrieval results can be joined back against
the graph for GraphRAG (vector search finds *which* records are
relevant; the graph then supplies the structured relationships around
them).
"""
from __future__ import annotations

from app.data.attack_framework import TECHNIQUES
from app.data.sample_cves import CVES
from app.data.threat_actors import CAMPAIGNS, MALWARE, THREAT_ACTORS


def build_documents() -> list[dict]:
    docs: list[dict] = []

    for cve in CVES:
        text = (
            f"{cve['id']}: {cve['title']}. {cve['description']} "
            f"CVSS {cve['cvss_score']} ({cve['severity']}). "
            f"Affected: {', '.join(cve['affected_products'])}. {cve['cwe']}."
        )
        docs.append({"id": f"doc-cve-{cve['id']}", "text": text, "source_type": "CVE", "source_id": cve["id"]})

    for tech in TECHNIQUES:
        text = (
            f"{tech['id']}: {tech['name']}. {tech['description']} "
            f"Detection guidance: {tech['detection_hint']}"
        )
        docs.append({"id": f"doc-technique-{tech['id']}", "text": text, "source_type": "Technique", "source_id": tech["id"]})

    for actor in THREAT_ACTORS:
        text = (
            f"{actor['name']} ({actor['id']}, aka {', '.join(actor['aliases'])}): {actor['description']}"
        )
        docs.append({"id": f"doc-actor-{actor['id']}", "text": text, "source_type": "Actor", "source_id": actor["id"]})

    for mal in MALWARE:
        text = f"{mal['name']} ({mal['type']}): {mal['description']}"
        docs.append({"id": f"doc-malware-{mal['id']}", "text": text, "source_type": "Malware", "source_id": mal["id"]})

    for camp in CAMPAIGNS:
        text = f"{camp['name']}: {camp['description']} (began {camp['start_date']})"
        docs.append({"id": f"doc-campaign-{camp['id']}", "text": text, "source_type": "Campaign", "source_id": camp["id"]})

    return docs
