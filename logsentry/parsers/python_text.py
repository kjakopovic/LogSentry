import re
from datetime import UTC, datetime

from logsentry.model import Level, LogEvent
from logsentry.parsers.base import Parser, exception_summary

# Format iz server/api/app/logging_setup.py: "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d{3}) "
    r"(?P<level>[A-Z]+)\s+(?P<logger>[\w.\-]+): (?P<message>.*)$"
)


class PythonTextParser(Parser):
    """Tekstualni log Pythonovog modula logging.

    Retci koji ne počinju zaglavljem (vrijeme, razina, logger) nastavak su
    prethodnog zapisa, npr. traceback. Takav zapis postaje jedan događaj.
    """

    def __init__(self, source: str, container: str | None = None) -> None:
        super().__init__(source, container)
        self._pending: dict | None = None

    def feed(self, line: str, received: datetime | None = None) -> list[LogEvent]:
        header = self._parse_header(line)
        if header is not None:
            emitted = self.flush()
            self._pending = {**header, "lines": [line]}
            return emitted
        if self._pending is not None:
            # Nastavak zapisa. Prazni retci pripadaju tracebacku (ulančane iznimke).
            self._pending["lines"].append(line)
            return []
        if not line.strip():
            return []
        event = self.unparsed(line, received)
        self._last_ts = event.ts
        return [event]

    @property
    def pending(self) -> bool:
        return self._pending is not None

    def flush(self) -> list[LogEvent]:
        if self._pending is None:
            return []
        pending, self._pending = self._pending, None
        lines = pending["lines"]
        traceback = "\n".join(lines[1:]).strip("\n") or None
        event = self.event(
            pending["ts"],
            pending["level"],
            pending["message"],
            "\n".join(lines).rstrip("\n"),
            logger=pending["logger"],
            traceback=traceback,
            error=exception_summary(traceback) if traceback else None,
        )
        self._last_ts = event.ts
        return [event]

    @staticmethod
    def _parse_header(line: str) -> dict | None:
        match = HEADER.match(line)
        if not match:
            return None
        try:
            level = Level.from_name(match["level"])
        except ValueError:
            return None
        ts = datetime.strptime(match["ts"], "%Y-%m-%d %H:%M:%S").replace(
            microsecond=int(match["ms"]) * 1000, tzinfo=UTC
        )
        return {
            "ts": ts,
            "level": level,
            "logger": match["logger"],
            "message": match["message"],
        }
