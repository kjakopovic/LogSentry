import math
from datetime import datetime, timedelta

from logsentry.detectors.base import BaseDetector
from logsentry.model import Alert, Level, LogEvent

MINUTE = timedelta(minutes=1)
MAX_GAP_MINUTES = 120


class ErrorSpikeDetector(BaseDetector):
    """Skok broja grešaka po minuti u odnosu na uobičajenu razinu.

    Uobičajena razina je eksponencijalno ponderirani prosjek (EWMA) i varijanca broja
    grešaka po minuti. Alert se javlja kad tekuća minuta prijeđe prosjek + sigma * devijacija.
    Prosjek se nakon svake minute pomiče prema novoj vrijednosti, pa se prag sam
    prilagođava prometu: aplikacija koja inače ima više grešaka ima i viši prag.
    """

    name = "spike"

    def __init__(
        self, sigma: float = 3.0, alpha: float = 0.3, min_count: int = 10, warmup_minutes: int = 5
    ) -> None:
        self.sigma = sigma
        self.alpha = alpha
        self.min_count = min_count
        self.warmup_minutes = warmup_minutes
        self.mean = 0.0
        self.variance = 0.0
        self.minutes_seen = 0
        self._minute: datetime | None = None
        self._count = 0
        self._alerted = False

    @property
    def threshold(self) -> float:
        # Devijacija ispod 1 dala bi prag tik uz prosjek, pa bi jedna greška više bila "skok".
        return self.mean + self.sigma * max(math.sqrt(self.variance), 1.0)

    def feed(self, event: LogEvent) -> list[Alert]:
        self._advance(event.ts)
        if event.level < Level.ERROR:
            return []
        self._count += 1
        if (
            self._alerted
            or self.minutes_seen < self.warmup_minutes
            or self._count < self.min_count
            or self._count <= self.threshold
        ):
            return []
        self._alerted = True
        return [
            Alert(
                ts=event.ts,
                detector=self.name,
                severity=Level.ERROR,
                key="errors",
                title=(
                    f"Skok grešaka: {self._count} u minuti, uobičajeno {self.mean:.1f} "
                    f"(prag {self.threshold:.1f})"
                ),
                details={
                    "count": self._count,
                    "mean": round(self.mean, 2),
                    "threshold": round(self.threshold, 2),
                },
            )
        ]

    def tick(self, now: datetime) -> list[Alert]:
        self._advance(now)
        return []

    def _advance(self, ts: datetime) -> None:
        """Zatvara minute koje su prošle. Minute bez grešaka ulaze u prosjek kao nula."""
        minute = ts.replace(second=0, microsecond=0)
        if self._minute is None:
            self._minute = minute
            return
        if minute <= self._minute:
            return  # zapis koji malo kasni pribraja se tekućoj minuti
        gap = int((minute - self._minute) / MINUTE)
        self._update(self._count)
        for _ in range(min(gap - 1, MAX_GAP_MINUTES)):
            self._update(0)
        self._minute, self._count, self._alerted = minute, 0, False

    def _update(self, count: int) -> None:
        if self.minutes_seen == 0:
            self.mean = float(count)
        else:
            diff = count - self.mean
            self.mean += self.alpha * diff
            self.variance = (1 - self.alpha) * (self.variance + self.alpha * diff * diff)
        self.minutes_seen += 1
