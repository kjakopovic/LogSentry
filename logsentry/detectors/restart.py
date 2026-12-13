from datetime import datetime, timedelta

from logsentry.detectors.base import BaseDetector
from logsentry.detectors.window import SlidingWindow
from logsentry.model import Alert, Level, LogEvent


class RestartDetector(BaseDetector):
    """Restart petlja i tišina.

    Restart petlja: kontejner se u prozoru pokrenuo više puta (događaj `start` iz
    `docker events`). Tišina: izvor koji je dosad pisao logove ne javlja se dulje od
    `silence` sekundi, dok se ostali izvori i dalje javljaju. Ako utihnu svi odjednom
    (npr. alat neko vrijeme nije prikupljao logove), to u povijesti nije tišina izvora.
    Uživo tišinu otkriva `tick`, po stvarnom vremenu.
    """

    name = "restart"

    def __init__(
        self,
        event_sources: frozenset[str],
        window: float = 300.0,
        threshold: int = 3,
        silence: float = 300.0,
    ) -> None:
        self.event_sources = event_sources
        self.window = window
        self.threshold = threshold
        self.silence = timedelta(seconds=silence)
        self._starts: dict[str, SlidingWindow[None]] = {}
        self._last_seen: dict[str, datetime] = {}
        self._silent: set[str] = set()
        self._latest: datetime | None = None  # vrijeme najnovijeg zapisa iz bilo kojeg izvora

    def feed(self, event: LogEvent) -> list[Alert]:
        if event.source in self.event_sources:
            return self._feed_docker_event(event)

        # Sat je vrijeme prethodnog zapisa: tko je do tada šutio dulje od praga, utihnuo je
        # dok su drugi još pisali.
        if self._latest is not None and event.ts - self._latest >= self.silence:
            # Nitko se nije javljao: logovi se nisu prikupljali ili je sve bilo ugašeno.
            # Brojanje tišine kreće ispočetka za sve izvore.
            self._last_seen = dict.fromkeys(self._last_seen, event.ts)
            self._silent.clear()
        alerts = self.tick(self._latest) if self._latest is not None else []
        self._silent.discard(event.source)
        last = self._last_seen.get(event.source)
        if last is None or event.ts > last:
            self._last_seen[event.source] = event.ts
        if self._latest is None or event.ts > self._latest:
            self._latest = event.ts
        return alerts

    def tick(self, now: datetime) -> list[Alert]:
        alerts = []
        for source, last in self._last_seen.items():
            if now - last >= self.silence and source not in self._silent:
                self._silent.add(source)
                alerts.append(self._silence_alert(source, last, now))
        return alerts

    def _silence_alert(self, source: str, last: datetime, now: datetime) -> Alert:
        minutes = (now - last).total_seconds() / 60
        return Alert(
            ts=now,
            detector="silence",
            severity=Level.WARNING,
            key=source,
            title=f"Tišina: izvor {source} bez zapisa {minutes:.0f} min",
            details={
                "source": source,
                "last_event": last.isoformat(),
                "minutes": round(minutes, 1),
            },
        )

    def _feed_docker_event(self, event: LogEvent) -> list[Alert]:
        container = event.container or "?"
        if event.extra.get("action") == "oom":
            return [
                Alert(
                    ts=event.ts,
                    detector=self.name,
                    severity=Level.CRITICAL,
                    key=container,
                    title=f"Kontejner {container} ostao je bez memorije (OOM)",
                    details={"container": container},
                )
            ]
        if event.extra.get("action") != "start":
            return []
        window = self._starts.setdefault(container, SlidingWindow(self.window))
        window.add(event.ts, None)
        if len(window) < self.threshold:
            return []
        return [
            Alert(
                ts=event.ts,
                detector=self.name,
                severity=Level.CRITICAL,
                key=container,
                title=(
                    f"Restart petlja: {container} pokrenut {len(window)} puta "
                    f"u {self.window / 60:.0f} min"
                ),
                details={"container": container, "starts": len(window)},
            )
        ]
