import re
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, NoReturn

import plotext as plt
import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from logsentry import __version__
from logsentry.analysis import analyze_history, evaluate, load_incidents
from logsentry.config import (
    HOST_KEY_POLICIES,
    ConfigError,
    Profile,
    default_config_path,
    load_config,
    render_config,
)
from logsentry.detectors import DETECTORS, Engine, template
from logsentry.fetch import fetch_sources
from logsentry.live import LiveReader
from logsentry.model import Alert, Level, LogEvent
from logsentry.server import Outcome, fetch_health, human_size, run_checks, server_status
from logsentry.storage import GROUP_BY, Database, EventFilter
from logsentry.timeutil import parse_time_spec
from logsentry.transport import TransportError, open_transport

app = typer.Typer(help="Nadzor i analiza logova udaljenog servera.", no_args_is_help=True)
server_app = typer.Typer(help="Provjera veze i stanja servera.", no_args_is_help=True)
errors_app = typer.Typer(help="Greške grupirane po fingerprintu.", no_args_is_help=True)
app.add_typer(server_app, name="server")
app.add_typer(errors_app, name="errors")

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)

LEVEL_STYLES = {
    Level.UNPARSED: "dim italic",
    Level.DEBUG: "dim",
    Level.INFO: "",
    Level.WARNING: "yellow",
    Level.ERROR: "red",
    Level.CRITICAL: "bold red",
}
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")
OUTCOME_MARKS = {
    Outcome.OK: "[green]✓[/green]",
    Outcome.WARNING: "[yellow]![/yellow]",
    Outcome.FAILED: "[red]✗[/red]",
}

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Putanja do config.toml (zadano ~/.config/logsentry/config.toml).",
        envvar="LOGSENTRY_CONFIG",
    ),
]
ProfileOption = Annotated[
    str | None, typer.Option("--profile", "-p", help="Profil iz konfiguracije.")
]


class State:
    config_path: Path | None = None
    profile_name: str | None = None


state = State()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"logsentry {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    config: ConfigOption = None,
    profile: ProfileOption = None,
    version: Annotated[
        bool,
        typer.Option("--version", help="Ispiši verziju.", callback=_print_version, is_eager=True),
    ] = False,
) -> None:
    state.config_path = config
    state.profile_name = profile


def fail(message: str) -> NoReturn:
    err_console.print(f"[red]Greška:[/red] {message}")
    raise typer.Exit(1)


def load_profile() -> Profile:
    try:
        return load_config(state.config_path).profile(state.profile_name)
    except ConfigError as exc:
        fail(str(exc))


def parse_since(value: str | None, option: str) -> datetime | None:
    if value is None:
        return None
    try:
        return parse_time_spec(value)
    except ValueError as exc:
        fail(f"{option}: {exc}")


def parse_level(value: str | None) -> Level | None:
    if value is None:
        return None
    try:
        return Level.from_name(value)
    except ValueError as exc:
        fail(f"--level: {exc}")


# --- init -----------------------------------------------------------------------------------


@app.command()
def init(
    profile: Annotated[str, typer.Option(help="Ime profila.")] = "local",
    host: Annotated[str, typer.Option(help="Adresa servera.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="SSH port.")] = 2222,
    user: Annotated[str, typer.Option(help="Korisnik na serveru.")] = "logsentry",
    key: Annotated[str, typer.Option(help="Privatni SSH ključ.")] = "~/.ssh/logsentry_dev",
    host_key_policy: Annotated[
        str, typer.Option(help="strict ili accept-new (zapamti ključ servera pri prvom spajanju).")
    ] = "accept-new",
    log_dir: Annotated[str, typer.Option(help="Direktorij s logovima na serveru.")] = (
        "/var/log/demoapp"
    ),
    health_url: Annotated[
        str,
        typer.Option(
            help="Interni /health aplikacije, kako ga vidi server "
            "(na VPS-u http://127.0.0.1:8000/health)."
        ),
    ] = "http://api:8000/health",
    append: Annotated[
        bool, typer.Option("--append", help="Dodaj profil u postojeću konfiguraciju.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Prepiši postojeću konfiguraciju.")
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Ne pitaj, koristi zadane vrijednosti i opcije.")
    ] = False,
) -> None:
    """Napravi config.toml s profilom za demo aplikaciju."""
    path = state.config_path or default_config_path()
    if path.exists() and not (append or force):
        fail(f"{path} već postoji. Koristi --append za novi profil ili --force za prepisivanje.")

    if not yes:
        console.print(f"Konfiguracija će biti spremljena u [bold]{path}[/bold].\n")
        profile = typer.prompt("Ime profila", default=profile)
        host = typer.prompt("Adresa servera", default=host)
        port = typer.prompt("SSH port", default=port, type=int)
        user = typer.prompt("Korisnik", default=user)
        key = typer.prompt("Privatni SSH ključ", default=key)
        log_dir = typer.prompt("Direktorij s logovima na serveru", default=log_dir)

    if not re.fullmatch(r"[A-Za-z0-9_-]+", profile):
        fail("ime profila smije sadržavati samo slova, brojke, - i _")
    if host_key_policy not in HOST_KEY_POLICIES:
        fail(f"--host-key-policy mora biti jedno od: {', '.join(HOST_KEY_POLICIES)}")

    existing = path.read_text(encoding="utf-8") if append and path.exists() else ""
    if existing and re.search(rf"^\[profiles\.{re.escape(profile)}\]", existing, re.MULTILINE):
        fail(f"profil {profile!r} već postoji u {path}")

    text = render_config(
        profile=profile,
        host=host,
        port=port,
        user=user,
        key_file=key,
        host_key_policy=host_key_policy,
        log_dir=log_dir.rstrip("/"),
        health_url=health_url,
        header=not existing,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(existing.rstrip("\n") + "\n" + text if existing else text, encoding="utf-8")
    console.print(f"[green]✓[/green] Profil [bold]{profile}[/bold] spremljen u {path}")
    console.print("Sljedeći korak: [bold]logsentry server test[/bold]")


# --- server ---------------------------------------------------------------------------------


@server_app.command("test")
def server_test() -> None:
    """Provjeri vezu, čitanje logova, pristup Dockeru i najmanja prava."""
    profile = load_profile()
    with console.status(f"Provjeravam profil {profile.name}…"):
        checks = run_checks(profile)

    table = Table(show_header=False, box=None, padding=(0, 1))
    for check in checks:
        table.add_row(OUTCOME_MARKS[check.outcome], check.name, Text(check.details, style="dim"))
    console.print(table)
    if any(check.outcome is Outcome.FAILED for check in checks):
        raise typer.Exit(1)


@server_app.command("status")
def server_status_command() -> None:
    """Stanje kontejnera, log datoteka i diska na serveru."""
    profile = load_profile()
    try:
        with open_transport(profile) as transport:
            status = server_status(profile, transport)
    except TransportError as exc:
        fail(str(exc))

    if status.docker_error:
        err_console.print(f"[yellow]Docker:[/yellow] {status.docker_error}")
    else:
        containers = Table(title="Kontejneri", title_justify="left")
        containers.add_column("Ime")
        containers.add_column("Stanje")
        containers.add_column("Status")
        containers.add_column("Pokretanja (1 h)", justify="right")
        containers.add_column("Slika", style="dim")
        for c in status.containers:
            color = "green" if c.state == "running" else "red"
            starts = "-" if c.starts is None else str(c.starts)
            if c.starts and c.starts >= profile.detectors.restart_threshold:
                starts = f"[red]{starts}[/red]"
            containers.add_row(c.name, f"[{color}]{c.state}[/{color}]", c.status, starts, c.image)
        console.print(containers)

    files = Table(title="Log datoteke", title_justify="left")
    files.add_column("Izvor")
    files.add_column("Putanja")
    files.add_column("Veličina", justify="right")
    files.add_column("Zadnja izmjena")
    files.add_column("Arhive", justify="right")
    for f in status.files:
        modified = (
            _ago(datetime.fromtimestamp(f.modified, UTC)) if f.modified else "[red]ne postoji[/red]"
        )
        size = human_size(f.size) if f.size is not None else "-"
        files.add_row(f.source, f.path, size, modified, str(f.archives))
    console.print(files)
    if status.disk:
        console.print(f"Disk: {status.disk}")
    if status.health:
        mark = OUTCOME_MARKS[Outcome.OK if status.health.ok else Outcome.FAILED]
        console.print(f"Aplikacija (/health kroz tunel): {mark} {status.health.summary}")


# --- fetch ----------------------------------------------------------------------------------


@app.command()
def fetch(
    source: Annotated[
        list[str] | None,
        typer.Option("--source", "-s", help="Samo ovaj izvor (može više puta)."),
    ] = None,
    full: Annotated[
        bool, typer.Option("--full", help="Obriši spremljene zapise i pročitaj sve ispočetka.")
    ] = False,
) -> None:
    """Preuzmi nove zapise sa servera u lokalnu bazu."""
    profile = load_profile()
    try:
        with (
            console.status(f"Preuzimam logove ({profile.name})…"),
            open_transport(profile) as transport,
            Database(profile.database) as db,
        ):
            reports = fetch_sources(profile, transport, db, source, full)
    except (TransportError, ConfigError) as exc:
        fail(str(exc))

    table = Table()
    table.add_column("Izvor")
    table.add_column("Novih zapisa", justify="right")
    table.add_column("Napomene")
    for report in reports:
        notes = [f"[red]{report.error}[/red]"] if report.error else []
        if report.deleted:
            notes.append(f"obrisano {report.deleted} starih")
        notes += [f"[yellow]{w}[/yellow]" for w in report.warnings]
        table.add_row(report.source, f"{report.events:,}", "\n".join(notes))
    console.print(table)
    console.print(f"[dim]Baza: {profile.database}[/dim]")
    if any(report.error for report in reports):
        raise typer.Exit(1)


# --- search ---------------------------------------------------------------------------------

SourceFilter = Annotated[
    list[str] | None, typer.Option("--source", "-s", help="Samo ovaj izvor (može više puta).")
]
ContainerFilter = Annotated[
    list[str] | None,
    typer.Option("--container", "-c", help="Samo ovaj kontejner (može više puta)."),
]
SinceOption = Annotated[
    str | None, typer.Option(help="Od kada: 30m, 2h, 7d ili datum (2026-11-19T10:00), u UTC-u.")
]


@app.command()
def search(
    text: Annotated[
        str | None, typer.Argument(help="Riječi koje zapis mora sadržavati (sve).")
    ] = None,
    level: Annotated[
        str | None, typer.Option("--level", "-l", help="Najniža razina, npr. warning ili error.")
    ] = None,
    since: SinceOption = None,
    until: Annotated[str | None, typer.Option(help="Do kada, isti oblik kao --since.")] = None,
    source: SourceFilter = None,
    container: ContainerFilter = None,
    limit: Annotated[int, typer.Option("--limit", "-n", help="Najviše zapisa.", min=1)] = 50,
    details: Annotated[
        bool, typer.Option("--details", "-d", help="Prikaži traceback i dodatna polja.")
    ] = False,
    raw: Annotated[
        bool, typer.Option("--raw", help="Ispiši izvorne retke, npr. za grep ili datoteku.")
    ] = False,
) -> None:
    """Pretraži spremljene zapise. Vremena su u UTC-u."""
    profile = load_profile()
    flt = EventFilter(
        text=text,
        min_level=parse_level(level),
        since=parse_since(since, "--since"),
        until=parse_since(until, "--until"),
        sources=source or [],
        containers=container or [],
    )
    with Database(profile.database) as db:
        events = db.search(flt, limit)
        total = db.count(flt) if len(events) == limit else len(events)

    if raw:
        for event in events:
            typer.echo(event.raw)
        return

    if not events:
        console.print(
            "[dim]Nema zapisa za zadane uvjete. Jesi li pokrenuo `logsentry fetch`?[/dim]"
        )
        return
    for event in events:
        console.print(format_event(event))
        if details:
            _print_details(event)
    shown = f"Prikazano {len(events)} od {total:,} zapisa"
    console.print(f"[dim]{shown}{' (najnovijih)' if total > len(events) else ''}.[/dim]")


def format_event(event: LogEvent) -> Text:
    style = LEVEL_STYLES[event.level]
    line = Text()
    line.append(event.ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], style="dim")
    line.append(" ")
    line.append(f"{event.level.name:<8}", style=style or "default")
    line.append(f" {event.source:<11} ", style="cyan")
    line.append(event.message, style=style)
    if event.level >= Level.ERROR and (error := event.extra.get("error")):
        if error not in event.message:
            line.append(f"  ({error})", style="dim")
    return line


def _print_details(event: LogEvent) -> None:
    trace = event.extra.get("traceback") or event.extra.get("exception")
    if trace:
        console.print(Text(trace, style="dim"), soft_wrap=True)
    fields = {
        k: v for k, v in event.extra.items() if k not in ("traceback", "exception") and v != ""
    }
    if event.container:
        fields = {"container": event.container, **fields}
    if fields:
        console.print(Text("    " + "  ".join(f"{k}={v}" for k, v in fields.items()), style="dim"))


# --- watch ----------------------------------------------------------------------------------

SEVERITY_STYLES = {Level.WARNING: "yellow", Level.ERROR: "red", Level.CRITICAL: "bold red"}


def format_alert(alert: Alert) -> Text:
    style = SEVERITY_STYLES.get(alert.severity, "red")
    line = Text()
    line.append(alert.ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], style="dim")
    line.append(
        f" ▲ ALERT {DETECTORS.get(alert.detector, alert.detector)}: ", style=f"reverse {style}"
    )
    line.append(" " + alert.title, style=style)
    return line


@app.command()
def watch(
    source: SourceFilter = None,
    container: ContainerFilter = None,
    level: Annotated[
        str | None, typer.Option("--level", "-l", help="Prikaži samo ovu razinu i više.")
    ] = None,
    grep: Annotated[
        str | None, typer.Option("--grep", "-g", help="Prikaži samo zapise koji odgovaraju regexu.")
    ] = None,
    detect: Annotated[
        bool, typer.Option("--detect/--no-detect", help="Pokreći detektore nad novim zapisima.")
    ] = True,
    interval: Annotated[
        float, typer.Option(help="Koliko često se provjeravaju datoteke, u sekundama.", min=0.2)
    ] = 1.0,
    duration: Annotated[
        float | None, typer.Option(help="Zaustavi se nakon toliko sekundi (inače Ctrl+C).")
    ] = None,
) -> None:
    """Prati izvore uživo, sprema zapise u bazu i odmah javlja alerte.

    Filtri određuju samo što se ispisuje. U bazu i detektorima idu svi zapisi.
    """
    profile = load_profile()
    min_level = parse_level(level)
    try:
        pattern = re.compile(grep) if grep else None
    except re.error as exc:
        fail(f"--grep: neispravan regex ({exc})")

    def shown(event: LogEvent) -> bool:
        return (
            (min_level is None or event.level >= min_level)
            and (not container or event.container in container)
            and (pattern is None or pattern.search(event.raw) is not None)
        )

    try:
        selected = [profile.source(name) for name in source] if source else list(profile.sources)
        with open_transport(profile) as transport, Database(profile.database) as db:
            # Prvo se dočita sve što je nastalo od zadnjeg puta, bez ispisa.
            with console.status("Dočitavam zapise nastale od zadnjeg čitanja…"):
                reports = fetch_sources(profile, transport, db, [s.name for s in selected])
            caught_up = sum(r.events for r in reports)
            for report in reports:
                if report.error:
                    err_console.print(f"[yellow]{report.source}:[/yellow] {report.error}")

            engine = None
            if detect:
                # Detektori kreću zagrijani: znaju koje su greške već viđene i kolika je
                # uobičajena razina grešaka u zadnjih sat vremena.
                engine = Engine.for_profile(profile, known_errors=db.known_fingerprints())
                warm = EventFilter(since=datetime.now(UTC) - timedelta(hours=1))
                for event in db.iter_events(warm):
                    engine.feed(event)

            names = ", ".join(s.name for s in selected)
            console.print(
                f"[dim]Dočitano {caught_up:,} zapisa. Pratim: {names}. Prekid: Ctrl+C.[/dim]"
            )
            _watch_loop(profile, transport, db, selected, engine, shown, interval, duration)
    except (TransportError, ConfigError) as exc:
        fail(str(exc))


def _watch_loop(profile, transport, db, selected, engine, shown, interval, duration) -> None:
    cursors = {s.name: db.get_cursor(s.name) for s in selected}
    reader = LiveReader(profile, transport, selected, cursors, interval)
    deadline = None if duration is None else time.monotonic() + duration
    seen_notes: set[tuple[str, str]] = set()
    counts = {"events": 0, "alerts": 0}
    health_state: str | None = None
    next_health = 0.0
    next_tick = time.monotonic() + 1.0

    def handle_alerts(alerts: list[Alert]) -> None:
        if not alerts:
            return
        with db.transaction():
            db.insert_alerts(alerts)
        counts["alerts"] += len(alerts)
        for alert in alerts:
            console.print(format_alert(alert))

    reader.start()
    try:
        while deadline is None or time.monotonic() < deadline:
            batch = reader.get(timeout=0.25)
            if batch is not None:
                for note in [*batch.warnings, *([batch.error] if batch.error else [])]:
                    if (batch.source, note) not in seen_notes:
                        seen_notes.add((batch.source, note))
                        err_console.print(f"[yellow]{batch.source}:[/yellow] {note}")
                if batch.events:
                    # Zapisi i pozicija izvora spremaju se zajedno, kao kod naredbe fetch.
                    with db.transaction():
                        db.insert_events(batch.events)
                        db.save_cursor(batch.source, batch.cursor)
                    counts["events"] += len(batch.events)
                    alerts: list[Alert] = []
                    for event in batch.events:
                        if shown(event):
                            console.print(format_event(event))
                        if engine is not None:
                            alerts.extend(engine.feed(event))
                    handle_alerts(alerts)

            now = time.monotonic()
            if engine is not None and now >= next_tick:
                next_tick = now + 1.0
                handle_alerts(engine.tick(datetime.now(UTC)))
            if profile.health_url and now >= next_health:
                next_health = now + 10.0
                health = fetch_health(transport, profile.health_url)
                if health_state is not None and health.summary.split(", radi")[0] != health_state:
                    color = "green" if health.ok else "red"
                    console.print(f"[{color}]● /health: {health.summary}[/{color}]")
                health_state = health.summary.split(", radi")[0]
    except KeyboardInterrupt:
        pass
    finally:
        reader.stop()
    console.print(
        f"[dim]Praćenje završeno: {counts['events']:,} novih zapisa, "
        f"{counts['alerts']} alerta.[/dim]"
    )


# --- errors ---------------------------------------------------------------------------------


@errors_app.command("top")
def errors_top(
    since: SinceOption = None,
    source: SourceFilter = None,
    container: ContainerFilter = None,
    limit: Annotated[int, typer.Option("--limit", "-n", help="Najviše grupa.", min=1)] = 15,
) -> None:
    """Najčešće greške: broj, prvo i zadnje pojavljivanje, izvori."""
    profile = load_profile()
    flt = EventFilter(
        since=parse_since(since, "--since"), sources=source or [], containers=container or []
    )
    with Database(profile.database) as db:
        groups = db.error_groups(flt, limit)
    if not groups:
        console.print("[dim]Nema grešaka za zadane uvjete.[/dim]")
        return
    table = Table(title="Greške po fingerprintu", title_justify="left")
    table.add_column("Fingerprint", style="cyan", no_wrap=True)
    table.add_column("Broj", justify="right")
    table.add_column("Prvi put", no_wrap=True)
    table.add_column("Zadnji put", no_wrap=True)
    table.add_column("Izvori")
    table.add_column("Predložak poruke")
    for g in groups:
        table.add_row(
            g.fp,
            f"{g.count:,}",
            _fmt(g.first),
            _ago(g.last),
            ", ".join(g.sources),
            Text(template(g.example), style=LEVEL_STYLES[g.level]),
        )
    console.print(table)
    console.print("[dim]Detalji i traceback: logsentry errors show FINGERPRINT[/dim]")


@errors_app.command("show")
def errors_show(
    fp: Annotated[str, typer.Argument(help="Fingerprint ili njegov početak.")],
    examples: Annotated[int, typer.Option("--examples", "-n", help="Broj primjera.", min=1)] = 3,
) -> None:
    """Jedna greška: primjeri zapisa i puni traceback."""
    profile = load_profile()
    with Database(profile.database) as db:
        matching = [g for g in db.error_groups(EventFilter(), limit=100_000) if g.fp.startswith(fp)]
        if not matching:
            fail(f"nema greške s fingerprintom {fp!r} (vidi `logsentry errors top`)")
        if len(matching) > 1:
            fail(f"{fp!r} odgovara više grešaka: {', '.join(g.fp for g in matching[:8])}")
        group = matching[0]
        events = db.events_by_fingerprint(group.fp, examples)

    console.print(f"[bold cyan]{group.fp}[/bold cyan]  {template(group.example)}")
    console.print(
        f"[dim]{group.count:,} pojavljivanja, prvi put {_fmt(group.first)}, "
        f"zadnji put {_fmt(group.last)} UTC, izvori: {', '.join(group.sources)}[/dim]\n"
    )
    # Stariji primjeri u jednom retku, a zadnji s tracebackom i svim poljima.
    for event in events[:-1]:
        console.print(format_event(event))
    console.print(format_event(events[-1]))
    _print_details(events[-1])


# --- analyze --------------------------------------------------------------------------------


def _alert_table(alerts: list[Alert], title: str) -> Table:
    table = Table(title=title, title_justify="left")
    table.add_column("Vrijeme (UTC)", no_wrap=True)
    table.add_column("Detektor", no_wrap=True)
    table.add_column("Ozbiljnost", no_wrap=True)
    table.add_column("Nalaz")
    for alert in alerts:
        style = SEVERITY_STYLES.get(alert.severity, "")
        table.add_row(
            alert.ts.strftime("%Y-%m-%d %H:%M:%S"),
            DETECTORS.get(alert.detector, alert.detector),
            Text(alert.severity.name, style=style),
            alert.title,
        )
    return table


@app.command()
def analyze(
    since: SinceOption = None,
    until: Annotated[str | None, typer.Option(help="Do kada, isti oblik kao --since.")] = None,
    detector: Annotated[
        list[str] | None,
        typer.Option("--detector", "-D", help=f"Samo ovaj detektor: {', '.join(DETECTORS)}."),
    ] = None,
) -> None:
    """Pokreni sve detektore nad spremljenom poviješću i ispiši alerte."""
    for name in detector or []:
        if name not in DETECTORS:
            fail(f"--detector mora biti jedno od: {', '.join(DETECTORS)}")
    profile = load_profile()
    start, end = parse_since(since, "--since"), parse_since(until, "--until")
    with Database(profile.database) as db, console.status("Analiziram povijest…"):
        result = analyze_history(db, profile)
        # Alerti u bazi uvijek odgovaraju cijeloj povijesti, neovisno o filtrima ispisa.
        with db.transaction():
            db.replace_alerts(result.alerts)

    alerts = [
        a
        for a in result.alerts
        if (start is None or a.ts >= start)
        and (end is None or a.ts < end)
        and (not detector or a.detector in detector)
    ]
    if not result.events:
        console.print("[dim]Baza je prazna. Pokreni `logsentry fetch`.[/dim]")
        return
    if alerts:
        console.print(_alert_table(alerts, "Alerti"))
    else:
        console.print("[green]Nema alerta za zadane uvjete.[/green]")
    summary = ", ".join(
        f"{DETECTORS[name]}: {sum(1 for a in alerts if a.detector == name)}"
        for name in DETECTORS
        if any(a.detector == name for a in alerts)
    )
    console.print(
        f"[dim]Obrađeno {result.events:,} zapisa, {len(alerts)} alerta"
        f"{' (' + summary + ')' if summary else ''}. "
        f"Ponavljanja istog nalaza prešućena: {result.suppressed:,}.[/dim]"
    )
    fingerprints = result.engine.fingerprints
    if fingerprints and fingerprints.groups:
        console.print(
            f"[dim]Različitih grešaka: {len(fingerprints.groups)}. "
            "Pregled: logsentry errors top[/dim]"
        )


# --- report ---------------------------------------------------------------------------------


@app.command()
def report(
    since: Annotated[str, typer.Option(help="Od kada: 30m, 2h, 7d ili datum, u UTC-u.")] = "24h",
    until: Annotated[str | None, typer.Option(help="Do kada (zadano: sada).")] = None,
    output: Annotated[Path, typer.Option("--output", "-o", help="Datoteka izvještaja.")] = Path(
        "logsentry-report.html"
    ),
    top: Annotated[int, typer.Option(help="Koliko najčešćih grešaka prikazati.", min=1)] = 10,
) -> None:
    """Napravi HTML izvještaj s grafovima za zadano razdoblje."""
    profile = load_profile()
    start = parse_since(since, "--since")
    end = parse_since(until, "--until") or datetime.now(UTC)
    assert start is not None
    if start >= end:
        fail("--since mora biti prije --until")
    with console.status("Izrađujem izvještaj…"):
        from logsentry.report.html import build_report  # matplotlib se sporo učitava

        with Database(profile.database) as db:
            html = build_report(db, profile, start, end, top)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8")
    console.print(f"[green]✓[/green] Izvještaj spremljen u [bold]{output}[/bold]")


# --- evaluate -------------------------------------------------------------------------------


@app.command("evaluate")
def evaluate_command(
    incidents: Annotated[
        Path,
        typer.Option(
            "--incidents", "-i", help="Zapisnik incidenata generatora prometa (--incident-log)."
        ),
    ],
) -> None:
    """Usporedi alerte s incidentima generatora: preciznost, odziv i kašnjenje."""
    profile = load_profile()
    try:
        known = load_incidents(incidents)
    except FileNotFoundError:
        fail(f"{incidents} ne postoji")
    except ValueError as exc:
        fail(str(exc))
    if not known:
        fail(f"{incidents} nema nijedan incident")
    with Database(profile.database) as db, console.status("Analiziram povijest…"):
        result = evaluate(known, analyze_history(db, profile).alerts)

    table = Table(title="Incidenti", title_justify="left")
    table.add_column("Scenarij")
    table.add_column("Početak (UTC)", no_wrap=True)
    table.add_column("Trajanje", justify="right")
    table.add_column("Otkriven")
    table.add_column("Kašnjenje", justify="right")
    table.add_column("Detektori")
    for incident in result.incidents:
        found = sorted({DETECTORS.get(a.detector, a.detector) for a in incident.alerts})
        table.add_row(
            incident.scenario + (f" ({incident.ip})" if incident.ip else ""),
            incident.start.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
            f"{(incident.end - incident.start).total_seconds():.0f} s",
            "[green]da[/green]" if incident.detected else "[red]ne[/red]",
            f"{incident.delay:.1f} s" if incident.delay is not None else "-",
            ", ".join(found) or "-",
        )
    console.print(table)
    if result.false_alerts:
        console.print(_alert_table(result.false_alerts, "Alerti bez pripadnog incidenta"))

    def percent(value: float | None) -> str:
        return "-" if value is None else f"{value:.0%}"

    detected = sum(1 for i in result.incidents if i.detected)
    console.print(
        f"Odziv: [bold]{percent(result.recall)}[/bold] "
        f"({detected} od {len(result.incidents)} incidenata otkriveno)"
    )
    console.print(
        f"Preciznost: [bold]{percent(result.precision)}[/bold] "
        f"({result.true_alerts} od {len(result.alerts)} alerta odgovara incidentu)"
    )
    if detected < len(result.incidents):
        raise typer.Exit(1)


# --- stats ----------------------------------------------------------------------------------


@app.command()
def stats(
    by: Annotated[
        str | None,
        typer.Option(
            help=f"Grupiranje: {', '.join(GROUP_BY)}. Bez toga: pregled po izvorima. "
            "Za HTTP statuse dodaj -s nginx, jer status bilježi i aplikacija."
        ),
    ] = None,
    level: Annotated[str | None, typer.Option("--level", "-l", help="Najniža razina.")] = None,
    since: SinceOption = None,
    source: SourceFilter = None,
    container: ContainerFilter = None,
    top: Annotated[int, typer.Option(help="Najviše redaka za --by error i status.")] = 15,
) -> None:
    """Statistika spremljenih zapisa, s grafom u terminalu."""
    if by is not None and by not in GROUP_BY:
        fail(f"--by mora biti jedno od: {', '.join(GROUP_BY)}")
    profile = load_profile()
    flt = EventFilter(
        min_level=parse_level(level),
        since=parse_since(since, "--since"),
        sources=source or [],
        containers=container or [],
    )
    with Database(profile.database) as db:
        if by is None:
            _print_overview(db, flt)
            return
        rows = db.group_counts(by, flt, limit=top if by in ("status", "error") else None)

    if not rows:
        console.print("[dim]Nema zapisa za zadane uvjete.[/dim]")
        return
    if by == "hour":
        _plot_hours(rows, flt.since)
    else:
        labels = [Level(key).name if by == "level" else str(key) for key, _ in rows]
        _plot_categories(labels, [n for _, n in rows], f"Zapisi po: {by}")


def _print_overview(db: Database, flt: EventFilter) -> None:
    summaries = db.source_summaries()
    if not summaries:
        console.print("[dim]Baza je prazna. Pokreni `logsentry fetch`.[/dim]")
        return
    table = Table(title="Izvori", title_justify="left")
    table.add_column("Izvor")
    table.add_column("Zapisa", justify="right")
    table.add_column("Od")
    table.add_column("Do")
    table.add_column("Zadnji fetch")
    for s in summaries:
        table.add_row(
            s.source,
            f"{s.events:,}",
            _fmt(s.first),
            _fmt(s.last),
            _ago(s.fetched_at) if s.fetched_at else "-",
        )
    console.print(table)

    rows = db.group_counts("level", flt)
    total = sum(n for _, n in rows) or 1
    levels = Table(title="Po razini", title_justify="left")
    levels.add_column("Razina")
    levels.add_column("Zapisa", justify="right")
    levels.add_column("Udio", justify="right")
    for key, n in sorted(rows, key=lambda row: -row[0]):
        lvl = Level(key)
        levels.add_row(Text(lvl.name, style=LEVEL_STYLES[lvl]), f"{n:,}", f"{n / total:.1%}")
    console.print(levels)


def _plot_categories(labels: list[str], values: list[int], title: str) -> None:
    labels = [label if len(label) <= 50 else label[:49] + "…" for label in labels]
    label_width = max(len(label) for label in labels)
    number_width = len(f"{max(values):,}")
    bar_width = max(10, min(console.width, 110) - label_width - number_width - 4)
    console.print(f"[bold]{title}[/bold]")
    for label, value in zip(labels, values, strict=True):
        length = max(1, round(value / max(values) * bar_width))
        console.print(
            f"{label:<{label_width}}  [blue]{'█' * length}[/blue] {value:,}", soft_wrap=True
        )


def _plot_hours(rows: list[tuple[str, int]], since: datetime | None) -> None:
    counts = dict(rows)
    first = datetime.fromisoformat(rows[0][0]).replace(tzinfo=UTC)
    if since is not None:
        first = max(first, since.replace(minute=0, second=0, microsecond=0))
    last = datetime.fromisoformat(rows[-1][0]).replace(tzinfo=UTC)

    # Sati bez zapisa također se prikazuju, s nulom, da graf ne skriva tišinu.
    hours = []
    current = first
    while current <= last:
        hours.append(current)
        current += timedelta(hours=1)
    if len(hours) > 72:
        console.print("[yellow]Raspon je dulji od 72 sata, prikazujem zadnja 72.[/yellow]")
        hours = hours[-72:]

    values = [counts.get(h.strftime("%Y-%m-%dT%H"), 0) for h in hours]
    labels = [h.strftime("%d.%m. %Hh") for h in hours]
    plt.clear_figure()
    plt.bar(labels, values)
    plt.title("Zapisi po satu (UTC)")
    plt.plotsize(min(console.width, 120), 20)
    plt.theme("clear")
    step = max(1, len(labels) // 8)
    plt.xticks(list(range(1, len(labels) + 1, step)), labels[::step])
    chart = plt.build()
    if not sys.stdout.isatty():
        chart = ANSI_ESCAPE.sub("", chart)
    sys.stdout.write(chart + "\n")


def _fmt(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M") if ts else "-"


def _ago(ts: datetime) -> str:
    seconds = int((datetime.now(UTC) - ts).total_seconds())
    if seconds < 60:
        return f"prije {max(seconds, 0)} s"
    if seconds < 3600:
        return f"prije {seconds // 60} min"
    if seconds < 86400:
        return f"prije {seconds // 3600} h"
    return f"prije {seconds // 86400} d"
