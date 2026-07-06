from app.data.attack_framework import TACTICS, TECHNIQUES
from app.data.sample_cves import CVES
from app.data.threat_actors import CAMPAIGNS, INDICATORS, MALWARE, THREAT_ACTORS
from app.graph.base import GraphStore


def seed_graph(store: GraphStore) -> None:
    store.load_dataset(
        cves=CVES,
        tactics=TACTICS,
        techniques=TECHNIQUES,
        actors=THREAT_ACTORS,
        malware=MALWARE,
        indicators=INDICATORS,
        campaigns=CAMPAIGNS,
    )
