# Agent-API

[Terug naar README](../README.nl.md) · [English](api.md)

Gebruik een vervallend agenttoken dat de beheerder heeft uitgegeven. Beide endpoints ontvangen JSON via HTTP POST, met `Content-Type: application/json` en `Authorization: Bearer <agenttoken>`. De API is voor programmatische clients. Stuur geen browserheader `Origin` of menselijke sessiecookie mee. Log geen requestheaders, bodies of leesresultaten. Werk lokaal of via een goedgekeurde privé-HTTPS-route.

| Methode en pad | Exacte velden (tekst) | Antwoord bij succes |
| --- | --- | --- |
| `POST /api/v1/get` | `folder`, `name` | `200 {"value":"…"}` |
| `POST /api/v1/put` | `folder`, `name`, `value` | `200 {"saved":true}` |

Map- en geheimnamen zijn onderdeel van de toegangscontrole: gebruik de exacte namen. De agent-API kan geen mappen opsommen of aanmaken en ondersteunt geen jokertekens. `put` kan een bestaande waarde vervangen. Een schrijftoken kan die waarde niet teruglezen. Gebruik bij voorkeur aparte lees- en schrijftokens, tenzij de taak beide nodig heeft.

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
