from datetime import datetime, timedelta

from logsentry.config import Profile
from logsentry.detectors.base import BaseDetector
from logsentry.detectors.bruteforce import BruteForceDetector
from logsentry.detectors.fingerprint import FingerprintDetector
from logsentry.detectors.new_error import NewErrorDetector
from logsentry.detectors.restart import RestartDetector
from logsentry.detectors.scan import ScanDetector
from logsentry.detectors.spike import ErrorSpikeDetector
from logsentry.model import Alert, LogEvent


class Engine:
    """Pokreće sve detektore nad istim tokom zapisa i uklanja ponovljene alerte.

    Detektor bi isti nalaz javljao pri svakom novom zapisu (npr. svaki sljedeći neuspjeli
    login napadača). Zato isti par (detektor, ključ) šuti dok ne prođe `cooldown`.
    """

    def __init__(self, detectors: list[BaseDetector], cooldown: float = 300.0) -> None:
        self.detectors = detectors
        self.cooldown = timedelta(seconds=cooldown)
        self.suppressed = 0
        self._last_alert: dict[tuple[str, str], datetime] = {}

    @classmethod
    def for_profile(cls, profile: Profile, known_errors: set[str] | None = None) -> "Engine":
        """`known_errors` su fingerprinti već viđeni u bazi (za rad uživo)."""
        s = profile.detectors
        http = profile.http_sources
        events = frozenset(src.name for src in profile.sources if src.type == "events")
        return cls(
            [
                FingerprintDetector(),
                NewErrorDetector(s.new_error_warmup, known_errors, http | events),
                ErrorSpikeDetector(
                    s.spike_sigma, s.spike_alpha, s.spike_min_count, s.spike_warmup_minutes
                ),
                RestartDetector(events, s.restart_window, s.restart_threshold, s.silence),
                BruteForceDetector(
                    http, s.bruteforce_window, s.bruteforce_threshold, s.bruteforce_paths
                ),
                ScanDetector(
                    http,
                    s.scan_window,
                    s.scan_min_requests,
                    s.scan_not_found_ratio,
                    s.scan_sensitive_hits,
                ),
            ],
            s.cooldown,
        )

    @property
    def fingerprints(self) -> FingerprintDetector | None:
        return next((d for d in self.detectors if isinstance(d, FingerprintDetector)), None)

    def feed(self, event: LogEvent) -> list[Alert]:
        return self._dedupe(alert for d in self.detectors for alert in d.feed(event))

    def tick(self, now: datetime) -> list[Alert]:
        return self._dedupe(alert for d in self.detectors for alert in d.tick(now))

    def flush(self) -> list[Alert]:
        return self._dedupe(alert for d in self.detectors for alert in d.flush())

    def _dedupe(self, alerts) -> list[Alert]:
        kept = []
        for alert in alerts:
            key = (alert.detector, alert.key)
            last = self._last_alert.get(key)
            if last is not None and alert.ts - last < self.cooldown:
                self.suppressed += 1
                continue
            self._last_alert[key] = alert.ts
            kept.append(alert)
        return kept
