# Agent-API

[Terug naar README](../README.nl.md) · [English](api.md)

Gebruik een agenttoken dat de beheerder heeft uitgegeven. Beide endpoints ontvangen JSON via HTTP POST, met `Content-Type: application/json` en `Authorization: Bearer <agenttoken>`. De API is voor programmatische clients. Stuur geen browserheader `Origin` of menselijke sessiecookie mee. Log geen requestheaders, bodies of leesresultaten. Werk lokaal of via een goedgekeurde privé-HTTPS-route.

| Methode en pad | Exacte velden (tekst) | Antwoord bij succes |
| --- | --- | --- |
| `POST /api/v1/get` | `folder`, `name` | `200 {"value":"…"}` |
| `POST /api/v1/put` | `folder`, `name`, `value` | `200 {"saved":true}` |

Map- en geheimnamen zijn onderdeel van de toegangscontrole: gebruik de exacte namen. Toegang tot een map geldt ook voor de submappen (`Map/sub`). Jokertekens worden niet ondersteund. `put` kan een bestaande waarde vervangen. Een schrijftoken kan die waarde niet teruglezen. Gebruik bij voorkeur aparte lees- en schrijftokens, tenzij de taak beide nodig heeft.

## Fictieve voorbeelden

Dit zijn illustratieve HTTP-berichten, zonder werkende toegangscode. Lever bij een echte client het token aan via een goedgekeurde methode voor geheimen, niet via een Git-bestand of opdrachtregelargument.

```http
POST /api/v1/get HTTP/1.1
Host: 127.0.0.1:8888
Content-Type: application/json
Authorization: Bearer EXAMPLE-NOT-A-REAL-TOKEN

{"folder":"demo","name":"example-service"}
```

```http
POST /api/v1/put HTTP/1.1
Host: 127.0.0.1:8888
Content-Type: application/json
Authorization: Bearer EXAMPLE-NOT-A-REAL-TOKEN

{"folder":"demo","name":"example-service","value":"synthetic-demo-value"}
```

Gebruik een HTTP-client die `Content-Length` instelt. Handel deze antwoorden af zonder geheimen in diagnosetekst op te nemen: ontbrekend bearer-token (401), geweigerde aanvraag (403), ontbrekend geheim (404), ongeldige aanvraag (400) en onbeschikbare kluis (503). Verlopen en ingetrokken tokens worden geweigerd.

## Namen zoeken

`POST /api/v1/search` met `{"query":"cloud"}` geeft
`200 {"folders":[…],"items":[{"folder":"Ai","name":"Cloud Example"}],"truncated":false}`.
Het zoekt in namen van mappen en geheimen, zonder op hoofdletters te letten, op een deel
van de naam; met een `/` in de zoekterm zoek je op `map/naam`. Waarden worden nooit
doorzocht of teruggegeven. Een agenttoken ziet alleen mappen die het mag **lezen** (en de
submappen); een map met alleen schrijfrecht geeft niets. Een beheertoken krijgt alleen
passende mapnamen. De zoekterm is 1 tot 128 tekens; je krijgt hooguit 200 mappen en 200
geheimen, met `truncated` als er meer zijn. Elk leestoken kan zo alle namen in zijn mappen opvragen (bijvoorbeeld
`{"query":"/"}`), ook tokens die vóór dit endpoint zijn uitgegeven. Zoek zo de exacte naam op en lees de waarde
daarna met `/api/v1/get`.

## Mappen

- `POST /api/v1/folders/create` met `{"name":"Infra"}` geeft `201 {"created":true}`.
  Een **beheertoken** mag elke map maken. Een gewoon **agenttoken** mag een submap
  (`Map/sub`) maken van een map waarin het mag schrijven; daar heeft het dezelfde toegang.
  Een bestaande naam geeft 400.
- `POST /api/v1/folders/list` met `{}` (alleen beheertoken) geeft `{"folders":[…]}`.

## Tokenbeheer

Maak als menselijke beheerder een **Beheerderstoken** op de beheerpagina. Het
verloopt standaard na één uur; je kunt uitdrukkelijk kiezen voor geen vervaldatum.
Bewaar dit token zorgvuldig: het kan toegang uitgeven tot elke map, ook tot alle
huidige en toekomstige mappen. Het kan zelf geen geheimen lezen of schrijven,
geen andere beheerderstokens maken of intrekken en niet als mens inloggen.
Gewone agenttokens kunnen deze endpoints niet gebruiken.

Gebruik dezelfde HTTPS-API en Bearer-header. Alle verzoeken zijn POST met JSON:

- `/api/v1/tokens/list`: stuur `{}`; geeft metadata van gewone tokens terug, nooit de tokenwaarden.
- `/api/v1/tokens/create`: bijvoorbeeld
  `{"folders":["Automatisering"],"label":"taak","access":"read","ttl_hours":1}`.
  Rechten zijn `read`, `write` en `read_write`.
  Voor alle huidige en toekomstige mappen gebruik je `"folders":"*","confirm_all":true`.
  Het 201-antwoord bevat `id` en toont de waarde `token` eenmalig.
- `/api/v1/tokens/revoke`: stuur `{"id":"<id-van-gewoon-token>"}`.

Clients van de beheer-API moeten voor `ttl_hours` een geheel getal van 1 tot en met 720 opgeven. Het agenttoken verloopt op de gevraagde eindtijd of zodra het beheerderstoken verloopt, als dat eerder is. Een ontbrekende, lege (null) of ongeldige looptijd geeft HTTP 400 met `ttl_hours_must_be_integer_1_to_720`. Via de beheerinterface kun je nog steeds expliciet tokens zonder vervaldatum en voor alle mappen uitgeven. Intrekken van een beheerderstoken trekt in één transactie ook beide soorten agenttokens in die het sinds de upgrade heeft uitgegeven. Bij oudere tokens ontbreekt de uitgever. Controleer die afzonderlijk en trek ze zo nodig in.

### Verschillende rechten per map

Gebruik hetzelfde endpoint `/api/v1/tokens/create`, maar stuur onderstaande
beleidsvelden in plaats van de uniforme velden `folders` en `access`:

```json
{"label":"voorbeeldagent","ttl_hours":24,"default_access":"read","confirm_all":true,"permissions":{"Agent":"read_write"}}
```

Dit voorbeeld kan alle huidige en toekomstige mappen lezen en alleen in
`Agent` en de submappen daarvan schrijven. De meest specifieke mapregel wint.
Gebruik `default_access`: `null` zonder `confirm_all` als de standaard geen
toegang moet zijn. Een maprecht is `read`, `write`, `read_write` of (bij een
standaardrecht) `none`.
