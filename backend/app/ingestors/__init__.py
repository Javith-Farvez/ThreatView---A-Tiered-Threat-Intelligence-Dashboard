from app.ingestors.base import BaseIngestor, NormalizedThreat
from app.ingestors.alienvault import AlienVaultOTXIngestor
from app.ingestors.phishtank import PhishTankIngestor
from app.ingestors.demo_feed import DemoFeedIngestor

__all__ = [
    "BaseIngestor",
    "NormalizedThreat",
    "AlienVaultOTXIngestor",
    "PhishTankIngestor",
    "DemoFeedIngestor",
]
