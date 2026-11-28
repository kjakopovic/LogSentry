from dataclasses import dataclass, field

from logsentry.config import Profile
from logsentry.sources import SourceError, create_source
from logsentry.storage import Database
from logsentry.transport import Transport, TransportError


@dataclass(slots=True)
class FetchReport:
    source: str
    events: int = 0
    deleted: int = 0
    warnings: list[str] = field(default_factory=list)
    error: str | None = None


def fetch_sources(
    profile: Profile,
    transport: Transport,
    db: Database,
    names: list[str] | None = None,
    full: bool = False,
) -> list[FetchReport]:
    """Preuzima nove zapise iz odabranih izvora (ili svih) u bazu.

    Zapisi i nova pozicija izvora spremaju se u istoj transakciji. Ako čitanje
    pukne na pola, baza ostaje kakva je bila i sljedeći fetch kreće s istog mjesta.
    """
    selected = [profile.source(name) for name in names] if names else list(profile.sources)
    reports = []
    for config in selected:
        report = FetchReport(config.name)
        source = create_source(config, profile, transport)
        try:
            with db.transaction():
                if full:
                    report.deleted = db.reset_source(config.name)
                cursor = db.get_cursor(config.name)
                report.events = db.insert_events(source.read(cursor))
                db.save_cursor(config.name, source.cursor)
        except (SourceError, TransportError) as exc:
            report.events = report.deleted = 0
            report.error = str(exc)
        report.warnings = source.warnings
        reports.append(report)
    return reports
