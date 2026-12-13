"""Pokretanje detektora nad spremljenom poviješću i usporedba s poznatim incidentima."""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from logsentry.config import Profile
from logsentry.detectors import Engine
from logsentry.model import Alert
from logsentry.storage import Database


@dataclass(slots=True)
class Analysis:
    alerts: list[Alert]
    events: int
    suppressed: int
    engine: Engine


def analyze_history(
    db: Database,
    profile: Profile,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Analysis:
    """Provlači cijelu povijest kroz detektore, a vraća alerte iz traženog razdoblja.

    Detektori uvijek dobiju sve zapise od početka, jer im za prosudbu treba prethodno
    stanje: uobičajena razina grešaka i skup već viđenih grešaka.
    """
    engine = Engine.for_profile(profile)
    alerts: list[Alert] = []
    events = 0
    for event in db.iter_events():
        events += 1
        alerts.extend(engine.feed(event))
    alerts.extend(engine.flush())
    in_range = [
        a for a in alerts if (since is None or a.ts >= since) and (until is None or a.ts < until)
    ]
    return Analysis(in_range, events, engine.suppressed, engine)


# --- evaluacija ---------------------------------------------------------------------------

# Koji detektori trebaju reagirati na koji scenarij generatora prometa.
EXPECTED = {
    "bruteforce": {"bruteforce"},
    "scan": {"scan"},
    "db-outage": {"spike", "restart", "new_error"},
}
# Alert smije kasniti za krajem incidenta, npr. dok se aplikacija nakon ispada oporavlja.
GRACE = timedelta(seconds=90)
# Nginx bilježi vrijeme na cijele sekunde, pa alert može "prethoditi" početku incidenta.
CLOCK_SLACK = timedelta(seconds=1)


@dataclass(slots=True)
class Incident:
    scenario: str
    start: datetime
    end: datetime
    ip: str | None = None
    alerts: list[Alert] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return bool(self.alerts)

    @property
    def delay(self) -> float | None:
        """Sekunde od početka incidenta do prvog alerta."""
        if not self.alerts:
            return None
        return max(0.0, (min(a.ts for a in self.alerts) - self.start).total_seconds())

    def matches(self, alert: Alert) -> bool:
        if alert.detector not in EXPECTED.get(self.scenario, set()):
            return False
        if not self.start - CLOCK_SLACK <= alert.ts <= self.end + GRACE:
            return False
        return self.ip is None or alert.key == self.ip


def load_incidents(path: Path) -> list[Incident]:
    """Čita zapisnik generatora prometa (JSON po retku: scenario, start, end, ip)."""
    incidents = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            incidents.append(
                Incident(
                    scenario=data["scenario"],
                    start=datetime.fromisoformat(data["start"]),
                    end=datetime.fromisoformat(data["end"]),
                    ip=data.get("ip"),
                )
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"{path}, redak {number}: neispravan zapis ({exc})") from None
    return incidents


@dataclass(slots=True)
class Evaluation:
    incidents: list[Incident]
    alerts: list[Alert]
    false_alerts: list[Alert]
    window: tuple[datetime, datetime] | None

    @property
    def true_alerts(self) -> int:
        return len(self.alerts) - len(self.false_alerts)

    @property
    def precision(self) -> float | None:
        """Udio alerta koji odgovaraju stvarnom incidentu."""
        return self.true_alerts / len(self.alerts) if self.alerts else None

    @property
    def recall(self) -> float | None:
        """Udio incidenata koje je barem jedan očekivani detektor otkrio."""
        if not self.incidents:
            return None
        return sum(1 for i in self.incidents if i.detected) / len(self.incidents)


def evaluate(incidents: list[Incident], alerts: list[Alert]) -> Evaluation:
    """Uspoređuje alerte s incidentima koje je generator prometa zabilježio.

    Gledaju se samo alerti iz razdoblja pokusa (od prvog do zadnjeg incidenta, s malom
    rezervom). Alert je točan ako unutar incidenta dolazi od detektora koji taj scenarij
    treba prepoznati, a za napade i s adrese napadača.
    """
    if not incidents:
        return Evaluation([], [], [], None)
    start = min(i.start for i in incidents) - timedelta(seconds=60)
    end = max(i.end for i in incidents) + GRACE
    considered = [a for a in alerts if start <= a.ts <= end]
    false_alerts = []
    for alert in considered:
        matched = [i for i in incidents if i.matches(alert)]
        for incident in matched:
            incident.alerts.append(alert)
        if not matched:
            false_alerts.append(alert)
    return Evaluation(incidents, considered, false_alerts, (start, end))
