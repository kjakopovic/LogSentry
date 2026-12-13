from logsentry.detectors.base import BaseDetector
from logsentry.detectors.window import SlidingWindow
from logsentry.model import Alert, Level, LogEvent

MAX_TRACKED_IPS = 50_000

# Putanje koje obična aplikacija nema, a skeneri ih redovito isprobavaju.
SENSITIVE = (
    "/.env",
    "/.git",
    "/.aws",
    "/.ssh",
    "/wp-admin",
    "/wp-login",
    "/wp-content",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin",
    "/config.php",
    "/backup",
    "/db.sql",
    "/server-status",
    "/vendor/phpunit",
    "/cgi-bin",
    "/actuator",
)


def is_sensitive(path: str) -> bool:
    lowered = path.lower()
    return any(lowered.startswith(prefix) for prefix in SENSITIVE)


class ScanDetector(BaseDetector):
    """Skeniranje: adresa koja gotovo samo promašuje (404) ili isprobava poznate putanje."""

    name = "scan"

    def __init__(
        self,
        http_sources: frozenset[str],
        window: float = 60.0,
        min_requests: int = 15,
        not_found_ratio: float = 0.8,
        sensitive_hits: int = 3,
    ) -> None:
        self.http_sources = http_sources
        self.window = window
        self.min_requests = min_requests
        self.not_found_ratio = not_found_ratio
        self.sensitive_hits = sensitive_hits
        # Po adresi: (status, osjetljiva putanja ili None) za svaki zahtjev u prozoru.
        self._by_ip: dict[str, SlidingWindow[tuple[int, str | None]]] = {}

    def feed(self, event: LogEvent) -> list[Alert]:
        if event.source not in self.http_sources:
            return []
        extra = event.extra
        ip, status = extra.get("client_ip"), extra.get("status")
        if not ip or not isinstance(status, int):
            return []
        path = extra.get("path") or ""

        if len(self._by_ip) > MAX_TRACKED_IPS:
            self._by_ip.clear()
        window = self._by_ip.setdefault(ip, SlidingWindow(self.window))
        window.add(event.ts, (status, path.split("?", 1)[0] if is_sensitive(path) else None))

        requests = window.values()
        not_found = sum(1 for code, _ in requests if code == 404)
        sensitive = {hit for _, hit in requests if hit}
        ratio = not_found / len(requests)
        by_ratio = len(requests) >= self.min_requests and ratio >= self.not_found_ratio
        by_paths = len(sensitive) >= self.sensitive_hits
        if not (by_ratio or by_paths):
            return []
        reason = (
            f"{len(sensitive)} osjetljivih putanja"
            if by_paths
            else f"{not_found} od {len(requests)} zahtjeva vratilo 404"
        )
        return [
            Alert(
                ts=event.ts,
                detector=self.name,
                severity=Level.ERROR,
                key=ip,
                title=f"Skeniranje s adrese {ip}: {reason} u {self.window:.0f} s",
                details={
                    "ip": ip,
                    "requests": len(requests),
                    "not_found": not_found,
                    "paths": sorted(sensitive)[:10],
                },
            )
        ]
