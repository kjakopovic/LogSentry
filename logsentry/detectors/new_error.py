from datetime import datetime, timedelta

from logsentry.detectors.base import BaseDetector
from logsentry.detectors.fingerprint import fingerprint, template
from logsentry.model import Alert, Level, LogEvent


class NewErrorDetector(BaseDetector):
    """Javlja grešku čiji se fingerprint dosad nije pojavio.

    Na početku povijesti sve je "novo", pa se prvih `warmup` sekundi greške samo pamte.
    Uživo se poznati fingerprinti učitaju iz baze (`known`), pa zagrijavanja nema.

    Izvori iz `ignore_sources` (HTTP zahtjevi i Docker događaji) se preskaču. Kod ispada
    bi svaka putanja sa statusom 502 bila zasebna "nova greška", a uzrok je jedan i vidi
    se u logu aplikacije.
    """

    name = "new_error"

    def __init__(
        self,
        warmup: float = 600.0,
        known: set[str] | None = None,
        ignore_sources: frozenset[str] = frozenset(),
    ) -> None:
        self.ignore_sources = ignore_sources
        self.warmup = timedelta(seconds=warmup)
        self.known: set[str] = set(known or ())
        self.learning = known is None
        self._started: datetime | None = None

    def feed(self, event: LogEvent) -> list[Alert]:
        if self._started is None:
            self._started = event.ts
        if event.level < Level.ERROR or event.source in self.ignore_sources:
            return []
        fp = fingerprint(event)
        if fp in self.known:
            return []
        self.known.add(fp)
        if self.learning and event.ts - self._started < self.warmup:
            return []
        return [
            Alert(
                ts=event.ts,
                detector=self.name,
                severity=event.level,
                key=fp,
                title=f"Nova greška {fp}: {template(event)}",
                details={"fp": fp, "source": event.source, "message": event.message[:300]},
            )
        ]
