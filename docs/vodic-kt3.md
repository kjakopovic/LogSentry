# Vodič za 3. kontrolnu točku: pokretanje i logika

Ovaj dokument ima dva dijela. Prvi vodi korak po korak od praznog računala do otkrivenih
napada i gotovog HTML izvještaja. Drugi objašnjava kako alat radi iznutra i zašto je tako
napravljen.

Sve se radi lokalno. Server glumi kontejner `dev-ssh`, na koji se alat spaja pravim SSH-om,
isto kao što bi se spajao na VPS.

## Što je novo od 2. kontrolne točke

| Dio | Što radi | Gdje je kod |
|---|---|---|
| `watch` | Prati sve izvore uživo, sprema zapise, odmah javlja alerte | `logsentry/live.py`, `cli.py` |
| `docker logs -f` | Izlaz kontejnera stiže čim nastane, preživi restart kontejnera | `sources/docker.py` |
| `docker events` | Novi izvor: pokretanja i gašenja kontejnera | `sources/events.py` |
| Tunel | Interni `/health` dohvaća se kroz SSH (`direct-tcpip`) | `transport/ssh.py` |
| Šest detektora | Fingerprint, nova greška, skok grešaka, restart petlja, brute-force, skeniranje | `logsentry/detectors/` |
| `errors top · show` | Greške grupirane po fingerprintu, s tracebackom | `storage/db.py`, `cli.py` |
| `analyze` | Detektori nad cijelom poviješću | `logsentry/analysis.py` |
| `report` | HTML izvještaj s grafovima | `logsentry/report/` |
| `evaluate` | Preciznost i odziv prema zapisniku incidenata | `logsentry/analysis.py` |
| Generator | Bilježi točno vrijeme svakog incidenta (`--incident-log`) | `server/traffic_gen/` |

---

# 1. dio: korak po korak

Sve naredbe pokreću se iz korijena repozitorija, osim gdje piše drukčije.

## Korak 1: preduvjeti

Trebaju ti Docker s Compose dodatkom i Python 3.12 ili noviji.

```bash
docker compose version
```

```bash
python3 --version
```

Ako `docker` javlja da se ne može spojiti, na Linuxu s Docker Desktopom pokreni ga ovako:

```bash
systemctl --user start docker-desktop
```

## Korak 2: instalacija alata

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

Ovo sada instalira i `matplotlib` i `jinja2`, koji trebaju za HTML izvještaj. Ako si alat
instalirao prije, ponovi drugu naredbu.

```bash
.venv/bin/pytest
```

✅ `95 passed, 7 skipped`. Preskočeno je sedam integracijskih testova koji trebaju SSH; njih
pokrećeš u [koraku 11](#korak-11-testovi-preko-pravog-ssh-a).

## Korak 3: SSH ključ i postavke servera

Alat se na server prijavljuje ključem. Napravi ključ bez lozinke, samo za lokalni razvoj:

```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/logsentry_dev -C logsentry-dev
```

Ključ mora biti unutar home direktorija, jer Docker Desktop drugim mapama ne može pristupiti.

Ako još nemaš `server/.env`, napravi ga iz predloška i upiši lozinku baze u
`POSTGRES_PASSWORD` (lokalno može biti bilo što):

```bash
cp server/.env.example server/.env
```

Zatim uključi kontejner `dev-ssh`. Bez ovog retka `docker compose` ga ne pokreće:

```bash
echo "COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml" >> server/.env
```

## Korak 4: pokretanje demo aplikacije

```bash
cd server && docker compose up -d --build && cd ..
```

```bash
docker ps --format '{{.Names}}  {{.Status}}'
```

✅ Pet kontejnera: `demo-nginx`, `demo-api`, `demo-postgres`, `demo-traffic` i `demo-dev-ssh`.
`demo-traffic` odmah počinje slati jedan zahtjev u sekundi, pa logovi nastaju sami.

## Korak 5: konfiguracija alata i provjera veze

```bash
.venv/bin/logsentry init -y
```

Ovo stvara `~/.config/logsentry/config.toml` s profilom `local`: četiri izvora (`app`, `nginx`,
`api-stdout`, `docker-events`) i adresu internog `/health` endpointa.

Ako konfiguraciju već imaš od 2. kontrolne točke, u njoj nedostaju izvor `docker-events` i
`health_url`. Najlakše ju je napraviti iznova s `logsentry init -y --force`. Baza se ne dira,
a pri prvom otvaranju sama se nadogradi (dobije fingerprint grešaka i tablicu alerta).

```bash
.venv/bin/logsentry server test
```

✅ Osam kvačica. Nove su zadnje dvije:

```text
 ✓  Docker događaji     docker events je dopušten
 ✓  Tunel do /health    http://api:8000/health: HTTP 200, status: ok, database: up, radi 19 s
```

Tunel dokazuje da alat vidi endpoint koji izvana nije dostupan. Isti zahtjev kroz nginx vraća 404:

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1/health
```

```bash
.venv/bin/logsentry server status
```

✅ Tablica kontejnera sada ima stupac „Pokretanja (1 h)“, a na dnu je stanje aplikacije
dohvaćeno kroz tunel.

## Korak 6: pusti aplikaciju da radi desetak minuta

Dva detektora prvo uče što je normalno: skok grešaka prvih 5 minuta, a nova greška prvih
10 minuta povijesti. Ako napade pokreneš odmah, ta dva detektora još šute (brute-force,
skeniranje i restart petlja rade od prve sekunde).

U međuvremenu preuzmi što je dosad nastalo i pogledaj:

```bash
.venv/bin/logsentry fetch
```

```bash
.venv/bin/logsentry stats
```

## Korak 7: praćenje uživo (terminal 1)

```bash
.venv/bin/logsentry watch --level warning
```

`watch` prvo dočita sve što je nastalo od zadnjeg čitanja, a zatim ispisuje nove zapise kako
stižu. Filtar `--level warning` određuje samo što se ispisuje. U bazu i detektorima idu svi
zapisi. Ostavi ga da radi i otvori drugi terminal.

Ostali filtri:

```bash
.venv/bin/logsentry watch -s nginx --grep 'POST /login'
```

```bash
.venv/bin/logsentry watch -c api -l error
```

## Korak 8: napadi i ispad baze (terminal 2)

Svaki scenarij na kraju dopiše točno vrijeme incidenta u zapisnik. Taj zapisnik kasnije služi
za evaluaciju.

**Brute-force** (15 s, 10 pokušaja prijave u sekundi s jedne adrese):

```bash
python3 server/traffic_gen/traffic_gen.py bruteforce --incident-log server/logs/incidents.jsonl
```

✅ U terminalu 1 nakon otprilike jedne sekunde:

```text
▲ ALERT brute-force:  Brute-force s adrese 203.0.113.x: 10 odbijenih prijava u 60 s
```

**Skeniranje** (10 s, 20 zahtjeva u sekundi na putanje poput `/.env` i `/wp-admin/`):

```bash
python3 server/traffic_gen/traffic_gen.py scan --incident-log server/logs/incidents.jsonl
```

✅ `▲ ALERT skeniranje: … 3 osjetljivih putanja u 60 s`, gotovo odmah.

**Ispad baze** (gasi PostgreSQL na 60 s uz pet zahtjeva u sekundi, zatim čeka oporavak):

```bash
python3 server/traffic_gen/traffic_gen.py db-outage --incident-log server/logs/incidents.jsonl
```

✅ Redom se pojave:

```text
▲ ALERT nova greška:    Nova greška 1e2100a0: Database error on GET /orders: failed to resolve host …
▲ ALERT skok grešaka:   Skok grešaka: 11 u minuti, uobičajeno 2.8 (prag 10.7)
● /health: nedostupan (tunel do api:8000 nije uspio …)
▲ ALERT restart petlja: Restart petlja: demo-api pokrenut 3 puta u 5 min
● /health: HTTP 200, status: ok, database: up, radi 7 s
```

Kad scenarij završi, u terminalu 1 prekini `watch` s Ctrl+C. Ispiše koliko je zapisa i alerta
bilo.

## Korak 9: analiza povijesti

`watch` je sve spremio u bazu, pa se isti alerti mogu dobiti i naknadno, bez praćenja uživo:

```bash
.venv/bin/logsentry analyze
```

```bash
.venv/bin/logsentry analyze --since 30m --detector bruteforce --detector scan
```

Greške grupirane po fingerprintu:

```bash
.venv/bin/logsentry errors top
```

Uzmi neki fingerprint iz prvog stupca (dovoljno je prvih nekoliko znakova):

```bash
.venv/bin/logsentry errors show FINGERPRINT
```

✅ Primjeri zapisa i puni traceback zadnjeg.

## Korak 10: evaluacija i izvještaj

```bash
.venv/bin/logsentry evaluate --incidents server/logs/incidents.jsonl
```

✅ Tablica incidenata s kašnjenjem prvog alerta te odziv i preciznost.
U pokusu od 10. 12. 2026. (primjer izvještaja iz tog pokusa je
[primjer-izvjestaja.html](primjer-izvjestaja.html)) ispis je bio:

```text
 Scenarij                   Početak (UTC)        Trajanje  Otkriven  Kašnjenje  Detektori
 bruteforce (203.0.113.35)  2026-12-10 14:26:31      15 s  da            1.0 s  brute-force
 scan (203.0.113.185)       2026-12-10 14:27:11      10 s  da            0.0 s  skeniranje
 db-outage                  2026-12-10 14:27:45      66 s  da            0.5 s  nova greška, restart petlja, skok grešaka
Odziv: 100% (3 od 3 incidenata otkriveno)
Preciznost: 100% (9 od 9 alerta odgovara incidentu)
```

To je jedan pokus s tri incidenta, pa brojke pokazuju da sve radi, a ne koliko je alat točan
općenito. Za ozbiljniju procjenu scenarije treba ponoviti više puta i s drugim trajanjima.

```bash
.venv/bin/logsentry report --since 1h -o izvjestaj.html
```

```bash
xdg-open izvjestaj.html
```

✅ Jedna HTML datoteka: sažetak, tablica alerta, graf zapisa po razini s označenim alertima,
graf HTTP statusa, najčešće greške s tracebackom i adrese s najviše neuspjelih zahtjeva.

## Korak 11: testovi preko pravog SSH-a

```bash
LOGSENTRY_IT_KEY=~/.ssh/logsentry_dev LOGSENTRY_IT_LOG_DIR=server/logs .venv/bin/pytest tests/integration
```

✅ `7 passed`. Tri nova testa provjeravaju tunel (i da `sshd` odbija tunel prema bilo čemu
osim `api:8000`), `docker events` te da praćenje uživo na serveru ne ostavlja procese.

## Korak 12: gašenje

```bash
cd server && docker compose down && cd ..
```

Baza alata ostaje u `~/.local/share/logsentry/local.db`. Za potpuno čist početak obriši nju i
`server/logs/*`, a kontejnerima dodaj `-v` (`docker compose down -v`) da nestane i baza aplikacije.

## Ako nešto ne radi

| Simptom | Uzrok i rješenje |
|---|---|
| `server test`: ključ servera ne odgovara zapamćenom | `dev-ssh` je ponovno izgrađen pa ima novi ključ. Poruka greške ispisuje točnu `ssh-keygen -R` naredbu. |
| `mounts denied` pri `docker compose up` | Javni ključ nije u home direktoriju. Docker Desktop ne vidi druge mape. |
| Nema alerta za skok grešaka i novu grešku | Aplikacija nije radila 10 minuta prije napada ([korak 6](#korak-6-pusti-aplikaciju-da-radi-desetak-minuta)). |
| `analyze` ne nalazi restart petlju, a `watch` nije radio | Docker pamti samo zadnjih 256 događaja. Pokreni `fetch` odmah nakon ispada ili drži `watch` upaljen. |
| `db-outage treba Docker CLI` | Taj scenarij gasi kontejner baze, pa se pokreće na računalu, ne u kontejneru. |

---

# 2. dio: logika

## Tok podataka

```text
server                              SSH (jedna veza)                 lokalno
app.log, access.log ───────────── SFTP ──────────────┐
docker logs -f demo-api ───────── exec kanal ────────┼─> parser ─> LogEvent ─┬─> SQLite (+FTS5)
docker events ─────────────────── exec kanal ────────┘                       └─> Engine ─> Alert
api:8000/health ───────────────── direct-tcpip ──> server status, watch
```

Sve počiva na jednoj odluci: **svaki redak, iz bilo kojeg izvora, postaje isti objekt**
`LogEvent(ts, izvor, kontejner, razina, poruka, extra)`. Detektori, baza i ispis znaju samo za
`LogEvent`. Novi format loga zato traži samo novi parser, a ništa drugo se ne mijenja.

## Praćenje uživo (`watch`)

Tri vrste izvora prate se na tri načina:

| Izvor | Kako | Zašto |
|---|---|---|
| Datoteka | Svake sekunde isti `read()` koji koristi `fetch` | Taj kod već ispravno rješava rotaciju, `.gz` i nedovršen redak. `tail -f` bi to morao rješavati iznova. |
| `docker logs` | Trajna naredba `docker logs -f --since <pozicija>` | Retci stižu odmah. Kad se kontejner sruši, naredba završi, a alat je nakon sekunde pokrene ponovno od zadnje pozicije. |
| `docker events` | Trajna naredba `docker events --since <pozicija>` | Isto, uz filtar na `start`, `die`, `stop`, `restart`, `oom` i `health_status`. |

Svaki trajni izvor ima svoju dretvu, a sve datoteke dijele jednu (koriste isti SFTP kanal).
Dretve gotove skupine zapisa stavljaju u zajednički red. Glavna dretva vadi iz reda i radi tri
stvari istim redom kao `fetch`: sprema zapise i novu poziciju izvora **u istoj transakciji**,
predaje zapise detektorima i ispisuje one koji prolaze filtre. Baza se tako dira iz samo jedne
dretve, a prekid u bilo kojem trenutku ne ostavlja ni rupu ni duplikat.

Dva detalja koja nisu očita:

* **Traceback uživo.** Parser Python teksta ne zna da je traceback gotov dok ne vidi sljedeće
  zaglavlje. Zato izvor nakon pola sekunde tišine sam zaključi zapis. Dok parser nešto drži,
  spremljena pozicija ostaje na retku prije toga, pa se zapis ne može izgubiti ako se `watch`
  prekine baš tada.
* **Gašenje naredbi na serveru.** Trajne naredbe pokreću se s pseudoterminalom. Kad alat
  zatvori kanal, server im pošalje SIGHUP i one odmah nestaju. Bez toga bi `docker logs -f`
  ostao raditi na serveru do svog sljedećeg ispisa. Postoji integracijski test koji to provjerava.

Prije praćenja `watch` zagrije detektore: učita fingerprinte svih dosad viđenih grešaka i
provuče kroz detektore zadnjih sat vremena povijesti, bez javljanja alerta. Tako odmah zna što
je uobičajeno.

## Tunel

API je vezan samo na `127.0.0.1` (odnosno na Docker mrežu), a nginx za `/health` namjerno vraća
404. Do njega se dolazi SSH kanalom vrste `direct-tcpip`: server sam otvara TCP vezu prema
`api:8000`, a alat kroz kanal pošalje običan HTTP/1.0 zahtjev i pročita odgovor. Ne otvara se
nikakav lokalni port. `sshd` za korisnika `logsentry` dopušta tunel samo prema toj jednoj adresi
(`PermitOpen api:8000`), što također provjerava integracijski test.

## Detektori

Svi nasljeđuju `BaseDetector` s tri metode:

* `feed(event)` obradi jedan zapis i vrati alerte koje je izazvao,
* `tick(now)` javlja protok vremena kad zapisa nema (treba za tišinu i zatvaranje minute),
* `flush()` se zove na kraju obrade.

Detektor ne zna dolaze li zapisi iz povijesti ili uživo. `analyze` mu redom daje sve zapise iz
baze poredane po vremenu, a `watch` mu daje zapise kako stižu. **Isti kod, isti rezultat**, i
zato se detektori mogu testirati običnim unit testovima bez servera.

### 1. Fingerprint grešaka

Cilj je da ista greška uvijek dobije isti potpis, iako joj se tekst razlikuje.

```text
Database error on GET /users/3: connection to 172.28.0.3 failed
        │  promjenjivi dijelovi zamijene se oznakama
        ▼
Database error on GET /users/<NUM>: connection to <IP> failed | OperationalError
        │  SHA-1, prvih 8 znakova
        ▼
fp 1c9e02ab
```

Oznake su `<UUID>`, `<IP>`, `<EMAIL>`, `<STR>` (tekst u navodnicima), `<HEX>` i `<NUM>`. Uzima
se samo prvi redak poruke, a od iznimke samo njezina vrsta. Zato ista greška ima isti
fingerprint u JSON logu (`app`) i u tekstualnom logu (`api-stdout`). Za HTTP zahtjeve predložak
je `HTTP <status> <metoda> <putanja bez upita>`, jer 500 i 502 nisu ista greška.

Ovo je pojednostavljeni Drain: pravi Drain predloške uči iz podataka pomoću stabla, a ovdje su
pravila zadana unaprijed. Za logove jedne aplikacije to je dovoljno i potpuno je predvidljivo.

Fingerprint se računa pri spremanju zapisa razine ERROR i više i sprema u stupac `fp`, pa je
`errors top` običan `GROUP BY`.

### 2. Nova greška

Pamti skup viđenih fingerprinta. Greška čijeg fingerprinta nema u skupu daje alert. Na početku
povijesti sve je „novo“, pa se prvih 10 minuta (`new_error_warmup`) greške samo pamte. Uživo
zagrijavanja nema, jer se skup učita iz baze.

Gleda samo logove aplikacije, ne i nginx ni Docker događaje. U prvom pokusu je ispad baze dao
dvadesetak „novih grešaka“, jer je svaka kombinacija putanje i statusa 502, 503 ili 504 imala
svoj fingerprint. To su posljedice, a uzrok je jedan i vidi se u logu aplikacije. Nakon te
izmjene isti ispad daje pet alerta.

### 3. Skok broja grešaka

Broji greške po minuti i uspoređuje tekuću minutu s uobičajenom razinom:

```text
prosjek  μ ← μ + α · (x − μ)
varijanca σ² ← (1 − α) · (σ² + α · (x − μ)²)
alert kad je  x > μ + 3 · max(σ, 1)   i   x ≥ 10
```

`x` je broj grešaka u minuti, a `α = 0,3`. To je eksponencijalno ponderirani prosjek (EWMA):
novije minute vrijede više, stare polako blijede, i ne treba čuvati povijest. Prag se zato sam
prilagođava prometu. Aplikacija koja inače ima 20 grešaka u minuti neće dati alert na 25, a
ona koja ih ima dvije hoće na 12.

Tri zaštite od lažnih alerta: devijacija se ne spušta ispod 1 (inače bi kod mirnog sustava
jedna greška više bila skok), traži se barem 10 grešaka u minuti i prvih 5 minuta se samo uči.
Minute bez grešaka ulaze u prosjek kao nula. Alert se javlja čim tekuća minuta prijeđe prag,
ne tek kad minuta završi.

### 4. Restart petlja i tišina

Iz izvora `docker-events` broji događaje `start` po kontejneru u kliznom prozoru. Tri
pokretanja u 5 minuta su petlja. Ovo otkriva ono čega u logovima aplikacije nema: kad baza
padne, API se nakon pet neuspjelih pokušaja namjerno sruši, Docker ga pokrene, on se opet sruši.

Tišina je obrnuti slučaj: izvor koji je dosad pisao ne javlja se 5 minuta, dok ostali pišu.
Ako utihnu svi odjednom (npr. računalo je bilo ugašeno), to se u povijesti ne računa, jer
tada nije šutio izvor nego se ništa nije prikupljalo.

### 5. Brute-force

Za svaku IP adresu drži klizni prozor od 60 sekundi s odgovorima 401 i 403 na `/login`. Deset
takvih u prozoru daje alert s adresom kao ključem. Gleda samo nginx log: isti zahtjev bilježi i
aplikacija, pa bi brojanje oba izvora udvostručilo pokušaje.

### 6. Skeniranje

Opet prozor po adresi, s dva neovisna pravila:

* barem 15 zahtjeva od kojih je 80 % vratilo 404, ili
* tri različite osjetljive putanje (`/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`…).

Drugo pravilo hvata skener već nakon tri zahtjeva. Prvo hvata i skenere koji isprobavaju
putanje kojih nema na popisu. Običan korisnik koji povremeno dobije 404 ne ispunjava nijedno.

### Engine: jedan nalaz, jedan alert

Detektor bi isti nalaz javljao pri svakom novom zapisu, npr. pri svakom sljedećem neuspjelom
loginu napadača. `Engine` zato za svaki par (detektor, ključ) pamti vrijeme zadnjeg alerta i
sljedećih 5 minuta (`cooldown`) isti nalaz prešuti. Ključ je IP adresa, ime kontejnera ili
fingerprint, pa drugi napadač ili druga greška i dalje daju alert odmah.

Svi pragovi mijenjaju se u tablici `[detectors]` u `config.toml`. Popis s objašnjenjima je u
[config.example.toml](../config.example.toml).

## `analyze`, alerti u bazi i izvještaj

`analyze` uvijek provuče **cijelu** povijest kroz detektore, a `--since` i `--until` određuju
samo koji se alerti ispisuju. Detektorima treba prethodno stanje (uobičajena razina grešaka,
viđene greške), pa bi analiza od sredine povijesti dala drukčije i lošije rezultate.

Alerti se spremaju u tablicu `alerts`. `watch` ih dopisuje kako nastaju, a `analyze` ih zamijeni
svježe izračunatima. Isti alert (detektor, ključ, vrijeme) sprema se samo jednom.

`report` radi isto što i `analyze` za zadano razdoblje, a zatim iz baze vadi brojeve za grafove.
Grafovi su `matplotlib` SVG slike ugrađene u HTML, pa je izvještaj jedna datoteka koja radi bez
interneta. HTML slaže `jinja2` predložak `logsentry/report/templates/report.html`.

## Evaluacija

Generator prometa za svaki scenarij zapiše redak u zapisnik:

```json
{"scenario": "bruteforce", "start": "2026-12-10T14:26:30.512+00:00", "end": "2026-12-10T14:26:45.790+00:00", "ip": "203.0.113.77"}
```

`evaluate` zna koji detektori trebaju reagirati na koji scenarij:

| Scenarij | Očekivani detektori |
|---|---|
| `bruteforce` | brute-force, s adrese napadača |
| `scan` | skeniranje, s adrese napadača |
| `db-outage` | skok grešaka, restart petlja ili nova greška |

Alert je točan ako pada unutar incidenta (uz 90 sekundi dopuštenog kašnjenja nakon kraja i jednu
sekundu prije početka, jer nginx bilježi vrijeme na cijele sekunde), dolazi
od očekivanog detektora i, za napade, odnosi se na adresu napadača. Sve ostalo u razdoblju pokusa
je lažni alert.

* **Odziv** je udio incidenata s barem jednim točnim alertom.
* **Preciznost** je udio alerta koji su točni.
* **Kašnjenje** je vrijeme od početka incidenta do prvog točnog alerta.

## Poznata ograničenja

* Docker pamti samo zadnjih 256 događaja. Povijest restarta zato seže kratko unatrag; pouzdan
  zapis daje `watch` ili `fetch` ubrzo nakon događaja.
* Ista greška zapisana u dva izvora (`app` i `api-stdout`) broji se dvaput u `errors top`.
  Stupac „Izvori“ to pokazuje.
* Fingerprint pravila su zadana unaprijed. Poruka s promjenjivim dijelom koji nije broj, adresa
  ili tekst u navodnicima (npr. ime bez navodnika) dala bi više grupa.
* Sve je provjereno na lokalnom `dev-ssh` kontejneru, ne na pravom VPS-u.
