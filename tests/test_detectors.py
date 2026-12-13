from datetime import UTC, datetime, timedelta

from logsentry.detectors import Engine, fingerprint, mask, template
from logsentry.detectors.bruteforce import BruteForceDetector
from logsentry.detectors.fingerprint import FingerprintDetector
from logsentry.detectors.new_error import NewErrorDetector
from logsentry.detectors.restart import RestartDetector
from logsentry.detectors.scan import ScanDetector
from logsentry.detectors.spike import ErrorSpikeDetector
from logsentry.model import Alert, Level, LogEvent

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
HTTP = frozenset({"nginx"})


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def log(seconds: float, level: Level, message: str, source: str = "app", **extra) -> LogEvent:
    return LogEvent(at(seconds), source, level, message, message, extra=extra)


def request(seconds: float, ip: str, path: str, status: int, method: str = "GET") -> LogEvent:
    level = Level.WARNING if status >= 400 else Level.INFO
    return log(
        seconds,
        level,
        f"{method} {path} -> {status}",
        source="nginx",
        client_ip=ip,
        path=path,
        status=status,
        method=method,
    )


def docker_event(seconds: float, container: str, action: str) -> LogEvent:
    event = log(seconds, Level.INFO, f"{container}: {action}", "docker-events", action=action)
    event.container = container
    return event


def feed_all(detector, events) -> list[Alert]:
    return [alert for event in events for alert in detector.feed(event)]


# --- fingerprint ----------------------------------------------------------------------------


def test_mask_replaces_variable_parts() -> None:
    assert mask("User 4512 not found (ip 10.0.0.7)") == "User <NUM> not found (ip <IP>)"
    assert mask("Failed login for user 'admin'") == "Failed login for user <STR>"
    assert mask("job 3f2a9c1e-1111-4222-8333-123456789abc took 12.5 ms") == (
        "job <UUID> took <NUM> ms"
    )
    assert mask("request 9f3c2a7b1d00 failed") == "request <HEX> failed"
    # Brojevi koji su dio imena ostaju: to nije promjenjivi dio poruke.
    assert mask("psycopg3 pool exhausted") == "psycopg3 pool exhausted"


def test_same_error_has_same_fingerprint_across_sources_and_values() -> None:
    from_json = log(
        0, Level.ERROR, "Database error on GET /users/3: timeout", error="OperationalError: x"
    )
    from_text = log(
        9, Level.ERROR, "Database error on GET /users/77: timeout", "api-stdout",
        error="OperationalError: connection to 172.28.0.3 refused", traceback="...",
    )  # fmt: skip
    other = log(0, Level.ERROR, "Database error on GET /users/3: timeout", error="ValueError: x")

    assert template(from_json) == "Database error on GET /users/<NUM>: timeout | OperationalError"
    assert fingerprint(from_json) == fingerprint(from_text)
    assert fingerprint(from_json) != fingerprint(other)
    assert len(fingerprint(from_json)) == 8


def test_http_fingerprint_keeps_status_and_drops_query() -> None:
    a = request(0, "1.1.1.1", "/orders?limit=20", 502)
    b = request(5, "2.2.2.2", "/orders?limit=7", 502)
    c = request(5, "2.2.2.2", "/orders?limit=7", 500)

    assert template(a) == "HTTP 502 GET /orders"
    assert fingerprint(a) == fingerprint(b) != fingerprint(c)


def test_fingerprint_detector_groups_errors() -> None:
    detector = FingerprintDetector()
    feed_all(
        detector,
        [
            log(0, Level.ERROR, "User 1 exploded"),
            log(60, Level.ERROR, "User 2 exploded", "api-stdout"),
            log(90, Level.CRITICAL, "Disk full"),
            log(95, Level.WARNING, "User 3 not found"),
        ],
    )
    top = detector.top()

    assert [(g.count, g.template) for g in top] == [(2, "User <NUM> exploded"), (1, "Disk full")]
    assert top[0].sources == {"app", "api-stdout"}
    assert (top[0].first, top[0].last) == (at(0), at(60))


# --- nova greška ----------------------------------------------------------------------------


def test_new_error_learns_during_warmup_then_alerts_once() -> None:
    detector = NewErrorDetector(warmup=600)
    alerts = feed_all(
        detector,
        [
            log(0, Level.INFO, "API started"),
            log(30, Level.ERROR, "Known failure 1"),
            log(700, Level.ERROR, "Known failure 2"),
            log(710, Level.ERROR, "Brand new failure"),
            log(720, Level.ERROR, "Brand new failure"),
            log(730, Level.WARNING, "Just a warning, never seen"),
        ],
    )

    assert [a.ts for a in alerts] == [at(710)]
    assert alerts[0].title.endswith("Brand new failure")
    assert alerts[0].key == fingerprint(log(0, Level.ERROR, "Brand new failure"))


def test_new_error_with_known_set_has_no_warmup() -> None:
    known = {fingerprint(log(0, Level.ERROR, "Old failure"))}
    detector = NewErrorDetector(warmup=600, known=known)
    alerts = feed_all(
        detector, [log(1, Level.ERROR, "Old failure"), log(2, Level.ERROR, "Fresh failure")]
    )

    assert [a.title.split(": ", 1)[1] for a in alerts] == ["Fresh failure"]


# --- skok grešaka ---------------------------------------------------------------------------


def errors_in_minute(minute: int, count: int) -> list[LogEvent]:
    return [log(minute * 60 + i * (59 / max(count, 1)), Level.ERROR, "boom") for i in range(count)]


def test_spike_fires_when_minute_exceeds_baseline() -> None:
    detector = ErrorSpikeDetector(sigma=3, alpha=0.3, min_count=10, warmup_minutes=5)
    quiet = [event for minute in range(10) for event in errors_in_minute(minute, 2)]
    assert feed_all(detector, quiet) == []

    alerts = feed_all(detector, errors_in_minute(10, 40))

    assert len(alerts) == 1  # jedan alert po minuti, ne po svakoj grešci
    assert alerts[0].key == "errors"
    assert alerts[0].details["count"] == 10
    assert alerts[0].details["mean"] == 2.0


def test_spike_stays_quiet_during_warmup_and_for_usual_load() -> None:
    detector = ErrorSpikeDetector(warmup_minutes=5)
    # Greške odmah na početku: još se ne zna što je uobičajeno.
    assert feed_all(detector, errors_in_minute(0, 50)) == []

    busy = ErrorSpikeDetector(min_count=10, warmup_minutes=5)
    steady = [event for minute in range(12) for event in errors_in_minute(minute, 20)]
    assert feed_all(busy, steady) == []


def test_spike_counts_empty_minutes_as_zero() -> None:
    detector = ErrorSpikeDetector(warmup_minutes=5)
    feed_all(detector, errors_in_minute(0, 3))
    detector.tick(at(8 * 60))

    assert detector.minutes_seen == 8
    assert detector.mean < 1


# --- brute-force i skeniranje ---------------------------------------------------------------


def test_bruteforce_counts_failed_logins_per_ip_in_window() -> None:
    detector = BruteForceDetector(HTTP, window=60, threshold=5)
    attack = [request(i, "203.0.113.9", "/login", 401, "POST") for i in range(5)]
    noise = [
        request(1, "198.51.100.1", "/login", 401, "POST"),
        request(2, "198.51.100.1", "/login", 200, "POST"),
        request(3, "203.0.113.9", "/users/9", 404),
    ]
    alerts = feed_all(detector, sorted(attack + noise, key=lambda e: e.ts))

    assert [(a.key, a.details["failures"]) for a in alerts] == [("203.0.113.9", 5)]


def test_bruteforce_ignores_slow_attempts_and_other_sources() -> None:
    detector = BruteForceDetector(HTTP, window=60, threshold=5)
    slow = [request(i * 30, "203.0.113.9", "/login", 401, "POST") for i in range(10)]
    assert feed_all(detector, slow) == []

    # Isti zahtjev bilježi i aplikacija; brojanje oba izvora udvostručilo bi pokušaje.
    from_app = [request(i, "203.0.113.9", "/login", 401, "POST") for i in range(10)]
    for event in from_app:
        event.source = "app"
    assert feed_all(detector, from_app) == []


def test_scan_by_not_found_ratio() -> None:
    detector = ScanDetector(HTTP, window=60, min_requests=10, not_found_ratio=0.8)
    probes = [request(i, "203.0.113.5", f"/guess-{i}", 404) for i in range(10)]
    alerts = feed_all(detector, probes)

    assert len(alerts) == 1 and alerts[0].key == "203.0.113.5"
    assert alerts[0].details["not_found"] == 10


def test_scan_by_sensitive_paths_needs_few_requests() -> None:
    detector = ScanDetector(HTTP, sensitive_hits=3)
    probes = [
        request(0, "203.0.113.5", "/.env", 404),
        request(1, "203.0.113.5", "/wp-admin/", 404),
        request(2, "203.0.113.5", "/.git/config", 404),
    ]
    alerts = feed_all(detector, probes)

    assert len(alerts) == 1
    assert alerts[0].details["paths"] == ["/.env", "/.git/config", "/wp-admin/"]


def test_scan_ignores_normal_client_with_some_404s() -> None:
    detector = ScanDetector(HTTP, min_requests=10)
    visits = [request(i, "198.51.100.3", "/orders", 200) for i in range(15)]
    visits += [request(20 + i, "198.51.100.3", f"/users/{9000 + i}", 404) for i in range(5)]

    assert feed_all(detector, visits) == []


# --- restart petlja i tišina ----------------------------------------------------------------


def test_restart_loop_from_docker_events() -> None:
    detector = RestartDetector(frozenset({"docker-events"}), window=300, threshold=3)
    events = [
        docker_event(0, "demo-api", "start"),
        docker_event(10, "demo-api", "die"),
        docker_event(11, "demo-api", "start"),
        docker_event(15, "demo-postgres", "start"),
        docker_event(20, "demo-api", "die"),
        docker_event(21, "demo-api", "start"),
    ]
    alerts = feed_all(detector, events)

    assert [(a.detector, a.key, a.details["starts"]) for a in alerts] == [
        ("restart", "demo-api", 3)
    ]


def test_occasional_restarts_are_not_a_loop() -> None:
    detector = RestartDetector(frozenset({"docker-events"}), window=300, threshold=3)
    events = [docker_event(i * 400, "demo-api", "start") for i in range(5)]

    assert feed_all(detector, events) == []


def test_silence_in_history_and_live() -> None:
    detector = RestartDetector(frozenset(), silence=300)
    history = [
        log(0, Level.INFO, "a", "app"),
        log(10, Level.INFO, "b", "nginx"),
        # Rupa u svim izvorima (alat nije prikupljao logove) nije tišina izvora.
        log(2000, Level.INFO, "c", "nginx"),
        log(2010, Level.INFO, "d", "app"),
        # Od sada piše samo nginx: app je utihnuo.
        log(2200, Level.INFO, "e", "nginx"),
        log(2320, Level.INFO, "f", "nginx"),
        log(2330, Level.INFO, "g", "nginx"),
        log(2400, Level.INFO, "h", "nginx"),
    ]
    alerts = feed_all(detector, history)
    assert [(a.detector, a.key, a.ts) for a in alerts] == [("silence", "app", at(2320))]

    # Uživo sat ide i bez zapisa: sada šuti i nginx.
    assert detector.tick(at(2500)) == []
    live = detector.tick(at(2701))
    assert [(a.detector, a.key) for a in live] == [("silence", "nginx")]
    assert detector.tick(at(2800)) == []  # ista tišina javlja se jednom
    # Kad se izvor ponovno javi, sljedeća tišina opet se prijavljuje.
    assert detector.feed(log(2805, Level.INFO, "i", "nginx")) == []
    assert {a.key for a in detector.tick(at(3200))} == {"app", "nginx"}


# --- engine ---------------------------------------------------------------------------------


def test_engine_suppresses_repeats_within_cooldown() -> None:
    engine = Engine([BruteForceDetector(HTTP, window=60, threshold=3)], cooldown=120)
    first_wave = [request(i, "203.0.113.9", "/login", 401, "POST") for i in range(10)]
    second_wave = [request(200 + i, "203.0.113.9", "/login", 401, "POST") for i in range(3)]
    other_ip = [request(5 + i, "203.0.113.77", "/login", 401, "POST") for i in range(3)]
    events = sorted(first_wave + second_wave + other_ip, key=lambda e: e.ts)
    alerts = [alert for event in events for alert in engine.feed(event)]

    assert [(a.key, a.ts) for a in alerts] == [
        ("203.0.113.9", at(2)),
        ("203.0.113.77", at(7)),
        ("203.0.113.9", at(202)),
    ]
    assert engine.suppressed == 7


def test_new_error_ignores_http_and_docker_event_sources() -> None:
    detector = NewErrorDetector(known=set(), ignore_sources=frozenset({"nginx", "docker-events"}))
    alerts = feed_all(
        detector,
        [
            request(0, "198.51.100.1", "/orders", 502),
            docker_event(1, "demo-api", "die"),
            log(2, Level.ERROR, "Database error on GET /orders"),
        ],
    )
    assert [a.details["source"] for a in alerts] == ["app"]
