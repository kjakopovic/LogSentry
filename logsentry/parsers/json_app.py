import json
from datetime import datetime

from logsentry.model import Level, LogEvent
from logsentry.parsers.base import LineParser, exception_summary

CORE_FIELDS = ("ts", "level", "message")


class JsonParser(LineParser):
    """Jedan JSON objekt po retku s poljima ts, level i message. Ostala polja idu u extra."""

    def parse_line(self, line: str) -> LogEvent | None:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict) or not all(
            isinstance(data.get(key), str) for key in CORE_FIELDS
        ):
            return None
        try:
            ts = datetime.fromisoformat(data["ts"])
            level = Level.from_name(data["level"])
        except ValueError:
            return None
        if ts.tzinfo is None:
            return None

        extra = {key: value for key, value in data.items() if key not in CORE_FIELDS}
        if isinstance(extra.get("exception"), str):
            extra["error"] = exception_summary(extra["exception"])
        return self.event(ts, level, data["message"], line, **extra)
