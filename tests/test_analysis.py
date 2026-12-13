import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from logsentry.analysis import Incident, analyze_history, evaluate, load_incidents
from logsentry.config import load_config
from logsentry.model import Alert, Level, LogEvent
from logsentry.storage import Database

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
SOURCES = """
[[profiles.test.sources]]
name = "nginx"
type = "file"
path = "/var/log/demoapp/access.log"
parser = "nginx"

[[profiles.test.sources]]
name = "docker-events"
type = "events"
"""


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def request(seconds: float, ip: str, path: str, status: int) -> LogEvent:
    level = Level.ERROR if status >= 500 else Level.WARNING if status >= 400 else Level.INFO
    extra = {"client_ip": ip, "path": path, "status": status, "method": "GET"}
    return LogEvent(at(seconds), "nginx", level, f"GET {path} -> {status}", "raw", extra=extra)


def start(seconds: float, container: str) -> LogEvent:
    return LogEvent(
        at(seconds), "docker-events", Level.INFO, "start", "raw", container, {"action": "start"}
    )


def test_analyze_history_finds_all_scenarios(tmp_path: Path, write_config) -> None:
    profile = load_config(write_config(SOURCES)).profile()
    events = [request(i * 2, f"198.51.100.{i % 20}", "/orders", 200) for i in range(600)]
    events += [request(1300 + i, "203.0.113.9", "/login", 401) for i in range(12)]
    events += [request(1400 + i * 0.5, "203.0.113.50", f"/x{i}", 404) for i in range(20)]
    events += [request(1500 + i * 0.5, "198.51.100.3", "/orders", 502) for i in range(60)]
    events += [start(1500 + i * 5, "demo-api") for i in range(4)]

    with Database(profile.database) as db:
        with db.transaction():
            db.insert_events(events)  # namjerno nije vremenskim redom
        result = analyze_history(db, profile)
        later = analyze_history(db, profile, since=at(1450))

    found = {(a.detector, a.key) for a in result.alerts}
    assert ("bruteforce", "203.0.113.9") in found
    assert ("scan", "203.0.113.50") in found
    assert ("restart", "demo-api") in found
    assert ("spike", "errors") in found
    # Status 502 u nginx logu je posljedica, pa nije "nova greška".
    assert not any(a.detector == "new_error" for a in result.alerts)
    assert result.events == len(events)
    assert result.suppressed > 0
    # Razdoblje ograničava ispis, ali detektori i dalje vide cijelu povijest.
    assert {a.detector for a in later.alerts} == {"restart", "spike"}


def test_evaluate_matches_alerts_to_incidents() -> None:
    incidents = [
        Incident("bruteforce", at(0), at(15), ip="203.0.113.9"),
        Incident("scan", at(100), at(110), ip="203.0.113.50"),
        Incident("db-outage", at(200), at(260)),
    ]
    alerts = [
        Alert(at(3), "bruteforce", Level.CRITICAL, "203.0.113.9", "bf"),
        Alert(at(5), "bruteforce", Level.CRITICAL, "198.51.100.1", "kriva adresa"),
        Alert(at(205), "spike", Level.ERROR, "errors", "skok"),
        Alert(
            at(300), "restart", Level.CRITICAL, "demo-api", "petlja, unutar dopuštenog kašnjenja"
        ),
        Alert(at(5000), "spike", Level.ERROR, "errors", "izvan pokusa, ne broji se"),
    ]
    result = evaluate(incidents, alerts)

    assert [i.detected for i in incidents] == [True, False, True]
    assert incidents[0].delay == 3.0
    assert [a.title for a in result.false_alerts] == ["kriva adresa"]
    assert result.recall == pytest.approx(2 / 3)
    assert result.precision == pytest.approx(3 / 4)


def test_load_incidents(tmp_path: Path) -> None:
    path = tmp_path / "incidents.jsonl"
    entry = {
        "scenario": "scan",
        "start": "2026-12-01T10:00:00.000+00:00",
        "end": "2026-12-01T10:00:10.000+00:00",
        "ip": "203.0.113.50",
    }
    path.write_text(json.dumps(entry) + "\n\n")
    assert load_incidents(path) == [Incident("scan", at(0), at(10), "203.0.113.50")]

    path.write_text('{"scenario": "scan"}\n')
    with pytest.raises(ValueError, match="redak 1"):
        load_incidents(path)


def test_alert_with_truncated_second_still_matches() -> None:
    # Nginx zapisuje 10:00:00 za zahtjev u 10:00:00.3, a incident počinje u 10:00:00.2.
    incident = Incident("scan", at(0.2), at(10), ip="203.0.113.50")
    result = evaluate([incident], [Alert(at(0), "scan", Level.ERROR, "203.0.113.50", "scan")])

    assert incident.detected and incident.delay == 0.0
    assert result.precision == 1.0
