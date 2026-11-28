from abc import ABC, abstractmethod
from collections.abc import Iterator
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

    def __init__(self, config: SourceConfig, transport: Transport, parser: Parser) -> None:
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
