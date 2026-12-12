import queue
import threading
from abc import ABC, abstractmethod
from collections.abc import Iterator, Sequence
from typing import Any

from logsentry.config import SourceConfig
from logsentry.model import LogEvent
from logsentry.parsers import Parser
from logsentry.transport import Transport

Cursor = dict[str, Any]


class SourceError(Exception):
    pass


class Source(ABC):
    """Izvor logova koji zna nastaviti čitanje od mjesta gdje je zadnji put stao.

    read() vraća nove zapise. Tek kad ih se sve pročita, `cursor` sadrži novu
    poziciju, koju pozivatelj sprema zajedno sa zapisima u istoj transakciji.
    Tako prekinuto čitanje ne ostavlja ni rupe ni duplikate.
    """

    def __init__(self, config: SourceConfig, transport: Transport, parser: Parser | None) -> None:
        self.config = config
        self.transport = transport
        self.parser = parser
        self.cursor: Cursor | None = None
        self.warnings: list[str] = []

    @property
    def name(self) -> str:
        return self.config.name

    @abstractmethod
    def read(self, cursor: Cursor | None) -> Iterator[LogEvent]: ...

    def follow(
        self, cursor: Cursor | None, stop: threading.Event, interval: float = 1.0
    ) -> Iterator[list[LogEvent]]:
        """Praćenje uživo. Nakon svake vraćene skupine zapisa `cursor` je nova pozicija.

        Zadano ponašanje je ponavljanje read() svakih `interval` sekundi. Tako praćenje
        datoteke koristi isti kod kao `fetch`, uključujući rotaciju.
        """
        while not stop.is_set():
            events = list(self.read(cursor))
            if self.cursor is not None:
                cursor = self.cursor
            if events:
                yield events
            stop.wait(interval)

    def stream(
        self, command: Sequence[str], stop: threading.Event, idle: float
    ) -> Iterator[str | None]:
        """Retci naredbe bez kraja (npr. `docker logs -f`), kako pristižu.

        Kad `idle` sekundi nema novog retka vraća None, da pozivatelj može zaključiti
        zapis koji čeka nastavak. Završava kad naredba završi ili kad se postavi `stop`.
        """
        lines: queue.Queue[str | None] = queue.Queue()
        process = self.transport.start(command, follow=True)

        def pump() -> None:
            try:
                for line in process.lines():
                    lines.put(line)
            except Exception:  # noqa: BLE001, S110 - kraj čitanja, što god ga izazvalo
                pass
            finally:
                lines.put(None)

        thread = threading.Thread(target=pump, daemon=True)
        thread.start()
        try:
            while not stop.is_set():
                try:
                    line = lines.get(timeout=idle)
                except queue.Empty:
                    yield None
                    continue
                if line is None:
                    return
                yield line
        finally:
            process.close()
            thread.join(timeout=2)
