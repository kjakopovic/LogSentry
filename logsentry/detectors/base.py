from abc import ABC, abstractmethod
from datetime import datetime

from logsentry.model import Alert, LogEvent


class BaseDetector(ABC):
    """Zajedničko sučelje detektora.

    Detektor dobiva zapise jedan po jedan, vremenskim redom, i ne zna dolaze li iz
    povijesti (`analyze`) ili uživo (`watch`). Zato isti kod radi u oba slučaja.
    """

    name: str = ""

    @abstractmethod
    def feed(self, event: LogEvent) -> list[Alert]:
        """Obradi jedan zapis i vrati alerte koje je on izazvao."""

    def tick(self, now: datetime) -> list[Alert]:
        """Protok vremena bez novih zapisa. Koristi se uživo, npr. za otkrivanje tišine."""
        return []

    def flush(self) -> list[Alert]:
        """Kraj obrade: vrati alerte koji su čekali na još podataka."""
        return []
