# LogSentry

CLI alat u Pythonu koji se preko SSH-a spaja na server, preuzima povijest logova aplikacije,
prati ih uživo i sprema u lokalnu bazu. Nad prikupljenim podacima vlastitim algoritmima otkriva
greške, anomalije i napade.

Projekt je u izradi. Gotovi su veza sa serverom, preuzimanje logova, parseri, baza i pretraga.
Praćenje uživo, upitni jezik i detektori dolaze u sljedećim fazama.

## Naredbe

| Naredba | Što radi |
|---|---|
| `logsentry init` | Napravi `config.toml` s profilom za demo aplikaciju |
| `logsentry server test` | Provjeri vezu, čitanje logova, pristup Dockeru i najmanja prava |
| `logsentry server status` | Stanje kontejnera, log datoteka i diska |
| `logsentry fetch` | Preuzmi nove zapise u lokalnu bazu; `--full` čita sve ispočetka |
| `logsentry search [RIJEČI]` | Pretraga po tekstu, razini (`-l`), vremenu (`--since`), izvoru (`-s`) i kontejneru (`-c`) |
| `logsentry stats` | Pregled po izvorima i razinama; `--by hour\|status\|error\|...` s grafom |

Primjeri:

```bash
logsentry search --level error --since 2h
logsentry search ZeroDivisionError -s api-stdout -d     # s tracebackom
logsentry search wp-admin -s nginx --raw > scan.log      # izvorni retci
logsentry stats --by status -s nginx
logsentry --profile vps fetch
```

## Kako radi

```text
server                         SSH (paramiko)              lokalno
/var/log/demoapp/app.log  ──── SFTP ────────────┐
/var/log/demoapp/access.log ── SFTP ────────────┼──> parseri ──> SQLite + FTS5 ──> search, stats
docker logs demo-api ───────── exec ────────────┘
```

* **Izvori** pamte gdje su stali, pa svaki `fetch` čita samo nove retke. Datoteka se prepoznaje
  po inodeu i potpisu početka, što omogućuje dočitavanje ostatka iz rotirane arhive `.gz`.
* **Parseri** razumiju nginx access log, JSON log i tekstualni Python log. Traceback od više
  redaka postaje jedan zapis. Redak koji parser ne razumije sprema se kao `UNPARSED`.
* **Baza** je SQLite s FTS5 indeksom za pretragu teksta. Zapisi i nova pozicija izvora spremaju
  se u istoj transakciji, pa prekinut `fetch` ne ostavlja ni rupe ni duplikate.

## Struktura

| Putanja | Sadržaj |
|---|---|
| `logsentry/transport/` | SSH veza (exec, SFTP) i lokalni pristup s istim sučeljem |
| `logsentry/sources/` | Izvori: log datoteka i `docker logs` |
| `logsentry/parsers/` | Parseri za nginx, JSON i Python tekst |
| `logsentry/storage/` | SQLite baza i pretraga |
| `logsentry/cli.py` | Naredbe |
| `server/` | Demo aplikacija u Dockeru (nginx, FastAPI, PostgreSQL) i generator prometa |
| `server/dev-ssh/` | Lokalni SSH kontejner koji glumi VPS, samo za razvoj |
| `tests/` | Testovi; `tests/integration/` traže lokalni SSH kontejner |

## Razvoj

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
```

Lokalno pokretanje demo aplikacije i alata preko SSH-a, korak po korak:
[SERVER_SETUP.md](SERVER_SETUP.md). Deploy na VPS: [server/setup.md](server/setup.md).
Sve postavke alata: [config.example.toml](config.example.toml).
