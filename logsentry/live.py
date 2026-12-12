"""Praćenje više izvora uživo.

Svaki izvor čita se u svojoj dretvi i gotove skupine zapisa stavlja u zajednički red.
Glavna dretva (naredba `watch`) vadi skupine iz reda, sprema ih u bazu i predaje
detektorima. Baza se tako koristi samo iz jedne dretve, a spor izvor ne koči ostale.

Izvori koji čitaju datoteke dijele jednu dretvu, jer svi koriste isti SFTP kanal.
"""

import queue
import threading
from dataclasses import dataclass, field

from logsentry.config import Profile, SourceConfig
from logsentry.model import LogEvent
from logsentry.sources import Cursor, Source, SourceError, create_source
from logsentry.transport import Transport, TransportError


@dataclass(slots=True)
class Batch:
    source: str
    events: list[LogEvent] = field(default_factory=list)
    cursor: Cursor | None = None
    warnings: list[str] = field(default_factory=list)
    error: str | None = None


class LiveReader:
    def __init__(
        self,
        profile: Profile,
        transport: Transport,
        sources: list[SourceConfig],
        cursors: dict[str, Cursor | None],
        interval: float = 1.0,
    ) -> None:
        self.profile = profile
        self.transport = transport
        self.sources = sources
        self.cursors = dict(cursors)
        self.interval = interval
        self.batches: queue.Queue[Batch] = queue.Queue()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        files = [s for s in self.sources if s.type == "file"]
        if files:
            self._spawn(self._poll_files, files)
        for config in self.sources:
            if config.type != "file":
                self._spawn(self._follow, config)

    def _spawn(self, target, argument) -> None:
        thread = threading.Thread(target=target, args=(argument,), daemon=True)
        thread.start()
        self._threads.append(thread)

    def get(self, timeout: float) -> Batch | None:
        try:
            return self.batches.get(timeout=timeout)
        except queue.Empty:
            return None

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=3)

    def _emit(self, source: Source, events: list[LogEvent]) -> None:
        self.cursors[source.name] = source.cursor or self.cursors.get(source.name)
        self.batches.put(Batch(source.name, events, source.cursor, list(source.warnings)))
        source.warnings.clear()

    def _poll_files(self, configs: list[SourceConfig]) -> None:
        while not self._stop.is_set():
            for config in configs:
                source = create_source(config, self.profile, self.transport)
                try:
                    events = list(source.read(self.cursors.get(config.name)))
                except (SourceError, TransportError) as exc:
                    self.batches.put(Batch(config.name, error=str(exc)))
                    continue
                if events or source.warnings:
                    self._emit(source, events)
                elif source.cursor is not None:
                    self.cursors[config.name] = source.cursor
            self._stop.wait(self.interval)

    def _follow(self, config: SourceConfig) -> None:
        while not self._stop.is_set():
            source = create_source(config, self.profile, self.transport)
            try:
                for events in source.follow(
                    self.cursors.get(config.name), self._stop, self.interval
                ):
                    self._emit(source, events)
            except (SourceError, TransportError) as exc:
                self.batches.put(Batch(config.name, error=str(exc)))
            # Greška (npr. kontejner još ne postoji): pričekaj pa pokušaj ponovno.
            self._stop.wait(max(self.interval, 2.0))
