import re
from datetime import datetime, timedelta, timezone

from logsentry.model import Level, LogEvent
from logsentry.parsers.base import LineParser

# Format "timed" iz server/nginx/default.conf (combined + trajanje zahtjeva).
# rt i urt su opcionalni, pa parser razumije i obični combined format.
LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "(?P<referer>(?:[^"\\]|\\.)*)" '
    r'"(?P<agent>(?:[^"\\]|\\.)*)"'
    r'(?: rt=(?P<rt>[\d.]+))?(?: urt="(?P<urt>[^"]*)")?\s*$'
)
TIME = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) (?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})$"
)
# Nginx uvijek piše engleske nazive mjeseci, neovisno o jeziku sustava,
# pa ih ne čitamo preko strptime (%b ovisi o postavkama jezika).
MONTHS = {
    name: number
    for number, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}


def parse_nginx_time(text: str) -> datetime | None:
    match = TIME.match(text)
    if not match or match["mon"] not in MONTHS:
        return None
    offset = timedelta(hours=int(match["oh"]), minutes=int(match["om"]))
    if match["sign"] == "-":
        offset = -offset
    try:
        return datetime(
            int(match["year"]),
            MONTHS[match["mon"]],
            int(match["day"]),
            int(match["h"]),
            int(match["m"]),
            int(match["s"]),
            tzinfo=timezone(offset),
        )
    except ValueError:
        return None


def level_for_status(status: int) -> Level:
    if status >= 500:
        return Level.ERROR
    if status >= 400:
        return Level.WARNING
    return Level.INFO


class NginxParser(LineParser):
    def parse_line(self, line: str) -> LogEvent | None:
        match = LINE.match(line)
        if not match:
            return None
        ts = parse_nginx_time(match["time"])
        if ts is None:
            return None

        status = int(match["status"])
        request = match["request"]
        parts = request.split(" ")
        # Skeneri često šalju smeće umjesto zahtjeva, npr. "\x16\x03\x01" ili "-".
        method, path, protocol = parts if len(parts) == 3 else (None, None, None)
        what = f"{method} {path}" if method else f'"{request}"'

        return self.event(
            ts,
            level_for_status(status),
            f"{what} -> {status}",
            line,
            client_ip=match["ip"],
            method=method,
            path=path,
            protocol=protocol,
            status=status,
            bytes=0 if match["bytes"] == "-" else int(match["bytes"]),
            referer=None if match["referer"] == "-" else match["referer"],
            user_agent=match["agent"],
            request_time=float(match["rt"]) if match["rt"] else None,
            upstream_time=match["urt"] if match["urt"] not in (None, "-") else None,
        )
