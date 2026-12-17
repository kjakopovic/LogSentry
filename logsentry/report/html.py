"""HTML izvještaj za zadano razdoblje: sažetak, grafovi, alerti i najčešće greške.

Izvještaj je jedna datoteka. Grafovi (matplotlib) ugrađeni su kao SVG, pa se može
poslati e-poštom ili otvoriti bez interneta.
"""

import base64
import io
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import matplotlib

matplotlib.use("Agg")  # crtanje bez prozora, radi i na serveru bez zaslona
import matplotlib.dates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
from jinja2 import Environment, PackageLoader, select_autoescape  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

from logsentry.analysis import analyze_history  # noqa: E402
from logsentry.config import Profile  # noqa: E402
from logsentry.detectors import DETECTORS, template  # noqa: E402
from logsentry.model import Alert, Level  # noqa: E402
from logsentry.storage import Database, EventFilter  # noqa: E402

INK, MUTED, GRID, AXIS, SURFACE = "#0b0b0b", "#898781", "#e1e0d9", "#c3c2b7", "#fcfcfb"
# Boje stanja: iste znače isto na svim grafovima.
LEVEL_SERIES = [
    ("INFO i niže", "#2a78d6", lambda level: level < Level.WARNING),
    ("WARNING", "#fab219", lambda level: level == Level.WARNING),
    ("ERROR i CRITICAL", "#d03b3b", lambda level: level >= Level.ERROR),
]
STATUS_SERIES = [
    ("2xx", "#0ca30c", 2),
    ("3xx", "#2a78d6", 3),
    ("4xx", "#fab219", 4),
    ("5xx", "#d03b3b", 5),
]


@dataclass(slots=True)
class Chart:
    title: str
    note: str
    image: str  # data URI


def _buckets(since: datetime, until: datetime) -> tuple[list[datetime], int, str]:
    """Vremenski razredi grafa: minute za kraća razdoblja, sati za dulja."""
    hourly = until - since > timedelta(hours=6)
    step = timedelta(hours=1) if hourly else timedelta(minutes=1)
    current = since.replace(second=0, microsecond=0, **({"minute": 0} if hourly else {}))
    buckets = []
    while current <= until and len(buckets) < 2000:
        buckets.append(current)
        current += step
    return buckets, (13 if hourly else 16), ("sat" if hourly else "minuta")


def _figure_to_uri(fig) -> str:
    buffer = io.BytesIO()
    fig.savefig(buffer, format="svg", bbox_inches="tight", facecolor=SURFACE)
    plt.close(fig)
    return "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def _style(ax, ylabel: str) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(colors=MUTED, labelsize=8, length=0)
    ax.set_ylabel(ylabel, color=MUTED, fontsize=8)


def _stacked(
    buckets: list[datetime],
    series: list[tuple[str, str, list[int]]],
    ylabel: str,
    alerts: list[Alert] | None = None,
) -> str:
    fig, ax = plt.subplots(figsize=(10, 3.1))
    width = (buckets[1] - buckets[0]) * 0.86 if len(buckets) > 1 else timedelta(seconds=50)
    bottom = [0] * len(buckets)
    for label, color, values in series:
        if not any(values):
            continue
        ax.bar(
            buckets, values, width=width, bottom=bottom, color=color, label=label,
            edgecolor=SURFACE, linewidth=0.6, align="edge",
        )  # fmt: skip
        bottom = [b + v for b, v in zip(bottom, values, strict=True)]
    if alerts:
        top = max(bottom) or 1
        ax.scatter(
            [a.ts for a in alerts], [top * 1.08] * len(alerts), marker="v", s=36, color=INK,
            label="alert", zorder=3, clip_on=False,
        )  # fmt: skip
        ax.set_ylim(0, top * 1.16)
    _style(ax, ylabel)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.xaxis.set_major_formatter(
        matplotlib.dates.DateFormatter("%d.%m. %H:%M" if len(buckets) > 600 else "%H:%M", tz=UTC)
    )
    ax.legend(loc="upper left", fontsize=8, frameon=False, ncols=5, bbox_to_anchor=(0, 1.16))
    return _figure_to_uri(fig)


def _top_errors_chart(groups) -> str:
    groups = list(reversed(groups))
    fig, ax = plt.subplots(figsize=(10, 0.42 * len(groups) + 0.8))
    labels = [f"{g.fp}  {_shorten(template(g.example), 70)}" for g in groups]
    bars = ax.barh(labels, [g.count for g in groups], color="#2a78d6", height=0.62)
    ax.bar_label(bars, padding=4, fontsize=8, color=INK)
    _style(ax, "")
    ax.grid(False)
    ax.xaxis.set_visible(False)
    ax.spines["bottom"].set_visible(False)
    ax.tick_params(axis="y", labelsize=8, colors=INK)
    return _figure_to_uri(fig)


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_report(
    db: Database, profile: Profile, since: datetime, until: datetime, top: int = 10
) -> str:
    """Pokreće detektore nad poviješću i slaže HTML za razdoblje [since, until)."""
    analysis = analyze_history(db, profile, since, until)
    flt = EventFilter(since=since, until=until)
    buckets, chars, unit = _buckets(since, until)
    index = {b.strftime("%Y-%m-%dT%H:%M")[:chars]: i for i, b in enumerate(buckets)}

    def series_values(rows, belongs) -> list[int]:
        values = [0] * len(buckets)
        for bucket, key, count in rows:
            if bucket in index and key is not None and belongs(key):
                values[index[bucket]] += count
        return values

    charts = []
    level_rows = db.bucket_counts(flt, chars, "level")
    if level_rows:
        series = [
            (label, color, series_values(level_rows, lambda k, t=test: t(Level(k))))
            for label, color, test in LEVEL_SERIES
        ]
        charts.append(
            Chart(
                "Zapisi po razini",
                f"Jedan stupac je jedna {unit} (UTC). Trokuti označavaju trenutke alerta.",
                _stacked(buckets, series, "zapisa", analysis.alerts),
            )
        )
    http = sorted(profile.http_sources)
    if http:
        status_rows = db.bucket_counts(
            EventFilter(since=since, until=until, sources=http),
            chars,
            "json_extract(extra, '$.status')",
        )
        if status_rows:
            series = [
                (label, color, series_values(status_rows, lambda k, h=hundreds: k // 100 == h))
                for label, color, hundreds in STATUS_SERIES
            ]
            charts.append(
                Chart(
                    "HTTP odgovori po statusu",
                    f"Izvor: {', '.join(http)}. Jedan stupac je jedna {unit} (UTC).",
                    _stacked(buckets, series, "zahtjeva"),
                )
            )
    groups = db.error_groups(flt, top)
    if groups:
        charts.append(
            Chart(
                "Najčešće greške",
                "Greške grupirane po fingerprintu; broj je broj pojavljivanja u razdoblju.",
                _top_errors_chart(groups),
            )
        )

    level_totals = dict(db.group_counts("level", flt))
    total = sum(level_totals.values())
    errors = sum(n for level, n in level_totals.items() if level >= Level.ERROR)
    by_detector: dict[str, int] = {}
    for alert in analysis.alerts:
        by_detector[alert.detector] = by_detector.get(alert.detector, 0) + 1

    env = Environment(
        loader=PackageLoader("logsentry.report", "templates"),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["ts"] = lambda value: value.strftime("%d.%m.%Y. %H:%M:%S")
    env.filters["num"] = lambda value: f"{value:,}".replace(",", ".")
    return env.get_template("report.html").render(
        profile=profile.name,
        since=since,
        until=until,
        generated=datetime.now(UTC),
        total=total,
        errors=errors,
        error_share=f"{errors / total:.1%}" if total else "-",
        alerts=analysis.alerts,
        suppressed=analysis.suppressed,
        by_detector=[(DETECTORS.get(name, name), n) for name, n in sorted(by_detector.items())],
        detector_names=DETECTORS,
        charts=charts,
        groups=[
            {
                "group": g,
                "template": template(g.example),
                "trace": g.example.extra.get("traceback") or g.example.extra.get("exception"),
            }
            for g in groups
        ],
        clients=db.top_clients(EventFilter(since=since, until=until, sources=http)) if http else [],
        sources=db.group_counts("source", flt),
        Level=Level,
    )
