# LogSentry

CLI alat u Pythonu koji se preko SSH-a spaja na server, preuzima povijest logova aplikacije,
prati ih uživo i sprema u lokalnu bazu. Nad prikupljenim podacima vlastitim algoritmima otkriva
greške, anomalije i napade.

Rezultate prikazuje u terminalu i u HTML izvještaju s grafovima.

Kako sve pokrenuti lokalno i kako alat radi iznutra: [docs/vodic-kt3.md](docs/vodic-kt3.md).

## Naredbe

| Naredba | Što radi |
|---|---|
| `logsentry init` | Napravi `config.toml` s profilom za demo aplikaciju |
| `logsentry server test` | Provjeri vezu, čitanje logova, pristup Dockeru i najmanja prava |
| `logsentry server status` | Stanje kontejnera, log datoteka i diska |
| `logsentry fetch` | Preuzmi nove zapise u lokalnu bazu; `--full` čita sve ispočetka |
| `logsentry search [RIJEČI]` | Pretraga po tekstu, razini (`-l`), vremenu (`--since`), izvoru (`-s`) i kontejneru (`-c`) |
| `logsentry stats` | Pregled po izvorima i razinama; `--by hour\|status\|error\|...` s grafom |
| `logsentry watch` | Prati sve izvore uživo, sprema zapise i odmah javlja alerte; filtri `-l`, `-c`, `-s`, `--grep` |
| `logsentry errors top` | Greške grupirane po fingerprintu: broj, prvo i zadnje pojavljivanje |
| `logsentry errors show FP` | Jedna greška: primjeri i puni traceback |
| `logsentry analyze` | Pokreni sve detektore nad spremljenom poviješću |
| `logsentry report` | HTML izvještaj s grafovima za zadano razdoblje |
| `logsentry evaluate -i DATOTEKA` | Usporedi alerte s incidentima generatora: preciznost i odziv |

Primjeri:

```bash
logsentry search --level error --since 2h
logsentry search ZeroDivisionError -s api-stdout -d     # s tracebackom
logsentry search wp-admin -s nginx --raw > scan.log      # izvorni retci
logsentry stats --by status -s nginx
logsentry --profile vps fetch
logsentry watch --level warning --grep 'login|orders'    # uživo, s filtrima
logsentry errors top --since 1h
logsentry analyze --since 30m
logsentry report --since 2h -o izvjestaj.html
```

## Kako radi

```text
server                         SSH (paramiko)              lokalno
/var/log/demoapp/app.log  ──── SFTP ────────────┐
/var/log/demoapp/access.log ── SFTP ────────────┼──> parseri ──> SQLite + FTS5 ──> search, stats
docker logs -f demo-api ────── exec ────────────┤                     │
docker events ──────────────── exec ────────────┘                     └──> detektori ──> alerti,
api:8000/health ────────────── tunel ──> server status, watch                           report
```

* **Izvori** pamte gdje su stali, pa svaki `fetch` čita samo nove retke. Datoteka se prepoznaje
  po inodeu i potpisu početka, što omogućuje dočitavanje ostatka iz rotirane arhive `.gz`.
* **Parseri** razumiju nginx access log, JSON log i tekstualni Python log. Traceback od više
  redaka postaje jedan zapis. Redak koji parser ne razumije sprema se kao `UNPARSED`.
* **Baza** je SQLite s FTS5 indeksom za pretragu teksta. Zapisi i nova pozicija izvora spremaju
  se u istoj transakciji, pa prekinut `fetch` ne ostavlja ni rupe ni duplikate.
* **Detektori** nasljeđuju `BaseDetector` (`feed`, `tick`, `flush`) i dobivaju zapise jedan po
  jedan. Zato isti kod radi nad poviješću (`analyze`) i uživo (`watch`).

| Detektor | Kako radi |
|---|---|
| Fingerprint grešaka | Brojeve, IP adrese, UUID-e i tekst u navodnicima mijenja oznakama i hashira predložak |
| Nova greška | Fingerprint koji se dosad nije pojavio |
| Skok broja grešaka | Greške po minuti prema EWMA prosjeku i varijanci; alert iznad μ + 3σ |
| Restart petlja | Broj pokretanja kontejnera iz `docker events` u prozoru; javlja i tišinu izvora |
| Brute-force | Klizni prozor po IP adresi: previše odgovora 401/403 na `/login` |
| Skeniranje | Visok udio odgovora 404 po IP adresi ili pokušaji na poznate putanje (`/.env`, `/wp-admin`) |

Pragovi se mijenjaju u tablici `[detectors]` u `config.toml`. Isti nalaz ne ponavlja se dok
ne prođe `cooldown`.

## Struktura

| Putanja | Sadržaj |
|---|---|
| `logsentry/transport/` | SSH veza (exec, SFTP, tunel) i lokalni pristup s istim sučeljem |
| `logsentry/sources/` | Izvori: log datoteka, `docker logs` i `docker events` |
| `logsentry/parsers/` | Parseri za nginx, JSON i Python tekst |
| `logsentry/storage/` | SQLite baza, pretraga, alerti |
| `logsentry/detectors/` | Šest detektora i `Engine` koji ih pokreće |
| `logsentry/live.py` | Praćenje više izvora uživo (dretve i zajednički red) |
| `logsentry/analysis.py` | Detektori nad poviješću i evaluacija |
| `logsentry/report/` | HTML izvještaj (jinja2, matplotlib) |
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
