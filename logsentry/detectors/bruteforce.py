from logsentry.detectors.base import BaseDetector
from logsentry.detectors.window import SlidingWindow
from logsentry.model import Alert, Level, LogEvent

MAX_TRACKED_IPS = 50_000


class BruteForceDetector(BaseDetector):
    """Previše odbijenih prijava (401/403) s iste IP adrese u kliznom prozoru."""

    name = "bruteforce"

    def __init__(
        self,
        http_sources: frozenset[str],
        window: float = 60.0,
        threshold: int = 10,
        paths: tuple[str, ...] = ("/login",),
    ) -> None:
        self.http_sources = http_sources
        self.window = window
        self.threshold = threshold
        self.paths = paths
        self._by_ip: dict[str, SlidingWindow[None]] = {}

    def feed(self, event: LogEvent) -> list[Alert]:
        if event.source not in self.http_sources:
            return []
        extra = event.extra
        ip, path = extra.get("client_ip"), extra.get("path")
        if not ip or not path or extra.get("status") not in (401, 403):
            return []
        if not any(path.split("?", 1)[0] == p or path.startswith(p + "/") for p in self.paths):
            return []

        if len(self._by_ip) > MAX_TRACKED_IPS:
            self._by_ip.clear()  # zaštita memorije kod napada s jako puno adresa
        window = self._by_ip.setdefault(ip, SlidingWindow(self.window))
        window.add(event.ts, None)
        if len(window) < self.threshold:
            return []
        return [
            Alert(
                ts=event.ts,
                detector=self.name,
                severity=Level.CRITICAL,
                key=ip,
                title=(
                    f"Brute-force s adrese {ip}: {len(window)} odbijenih prijava "
                    f"u {self.window:.0f} s"
                ),
                details={"ip": ip, "failures": len(window), "path": path},
            )
        ]
