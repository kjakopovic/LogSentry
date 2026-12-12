from abc import ABC, abstractmethod
from datetime import UTC, datetime

from logsentry.model import Level, LogEvent


class Parser(ABC):
    """Pretvara retke jednog izvora u LogEvent zapise.

    Parser ima stanje, jer jedan zapis može zauzeti više redaka. Zato se retci
    predaju redom kroz feed(), a na kraju čitanja poziva se flush().
    """

    def __init__(self, source: str, container: str | None = None) -> None:
        self.source = source
        self.container = container
        self._last_ts: datetime | None = None

    @abstractmethod
    def feed(self, line: str, received: datetime | None = None) -> list[LogEvent]:
        """Obradi jedan redak. `received` je vrijeme kad je redak zapisan, ako ga izvor zna."""

    def flush(self) -> list[LogEvent]:
        """Vrati zapise koji još čekaju na kraj (npr. nedovršen traceback)."""
        return []

    @property
    def pending(self) -> bool:
        """Drži li parser zapis koji još nije vratio (čeka moguće nastavke)."""
        return False

    def unparsed(self, line: str, received: datetime | None = None) -> LogEvent:
        """Redak koji parser ne razumije ne odbacuje se, nego se sprema kao UNPARSED."""
        ts = received or self._last_ts or datetime.now(UTC)
        return self.event(ts, Level.UNPARSED, line, line)

    def event(
        self, ts: datetime, level: Level, message: str, raw: str, **extra: object
    ) -> LogEvent:
        return LogEvent(
            ts=ts,
            source=self.source,
            level=level,
            message=message,
            raw=raw,
            container=self.container,
            extra={k: v for k, v in extra.items() if v is not None},
        )


class LineParser(Parser):
    """Parser za formate u kojima je svaki redak jedan zapis."""

    def feed(self, line: str, received: datetime | None = None) -> list[LogEvent]:
        if not line.strip():
            return []
        event = self.parse_line(line)
        if event is None:
            event = self.unparsed(line, received)
        self._last_ts = event.ts
        return [event]

    @abstractmethod
    def parse_line(self, line: str) -> LogEvent | None:
        """Vrati događaj ili None ako redak nije u očekivanom formatu."""


def exception_summary(traceback_text: str) -> str | None:
    """Zadnji redak tracebacka, npr. "ZeroDivisionError: float division by zero"."""
    lines = [line.strip() for line in traceback_text.splitlines() if line.strip()]
    return lines[-1] if lines else None
