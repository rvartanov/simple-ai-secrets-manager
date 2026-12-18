# Agent API

[Back to README](../README.md) · [Nederlands](api.nl.md)

Use an agent token issued by the human operator. Both endpoints take JSON over HTTP POST, with `Content-Type: application/json` and `Authorization: Bearer <agent token>`. The API is for programmatic clients; do not add a browser `Origin` header or send a human session cookie. Do not log request headers, request bodies or read results. Run locally or use an approved private HTTPS route.

| Method and path | Exact fields (strings) | Successful response |
| --- | --- | --- |
| `POST /api/v1/get` | `folder`, `name` | `200 {"value":"…"}` |
| `POST /api/v1/put` | `folder`, `name`, `value` | `200 {"saved":true}` |

Folders and names are authorization-sensitive: use their exact names. Access to a folder also covers its subfolders (`Folder/child`). Wildcards are not supported. `put` can replace an existing value. A write-only token cannot read it back; prefer separate read and write tokens unless the job needs both.

## Synthetic examples

These are illustrative HTTP messages, not working credentials. In a real client inject the token via your approved secret-delivery mechanism, not via a Git file or command-line argument.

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

Use an HTTP client that sets `Content-Length`. Handle a missing bearer token (401), denied request (403), missing secret (404), invalid request (400) and unavailable vault (503) without including any secret in diagnostic output. Expired and revoked tokens are denied.

## Search names

`POST /api/v1/search` with `{"query":"cloud"}` returns
`200 {"folders":[…],"items":[{"folder":"Ai","name":"Cloud Example"}],"truncated":false}`.
It matches folder and item names, case-insensitively, as a substring; put a `/` in the
query to match `folder/name`. It never searches or returns values. An agent token sees
only folders it may **read** (and their subfolders); a write-only folder gives nothing.
An admin token gets matching folder names only. The query is 1 to 128 characters; at most
200 folders and 200 items come back, with `truncated` set when there are more. Every read token can list all names in its folders this way (for example
`{"query":"/"}`), including tokens issued before this endpoint existed. Use it to
find the exact name, then read the value with `/api/v1/get`.

## Folders

- `POST /api/v1/folders/create` with `{"name":"Infra"}` returns `201 {"created":true}`.
  An **admin token** may create any folder. A regular **agent token** may create a
  subfolder (`Parent/child`) of a folder it can write to; it gets the same access there.
  An existing name gives 400.
- `POST /api/v1/folders/list` with `{}` (admin token only) returns `{"folders":[…]}`.

## Token administration

A human operator can create an **Admin token** on the management page. It defaults to
one hour and may explicitly be issued without expiration. Treat it as sensitive:
it can issue access to any folder, including all current and future folders. It
cannot directly read or write secrets, issue or revoke other admin tokens, or sign
in as a human. Normal agent tokens cannot use these endpoints.

Use the same HTTPS API and Bearer header. All calls are POST with JSON:

- `/api/v1/tokens/list`: send `{}`; returns regular token metadata, never token values.
- `/api/v1/tokens/create`: for example
  `{"folders":["Automation"],"label":"job","access":"read","ttl_hours":1}`.
  Rights are `read`, `write` or `read_write`. For every
  current and future folder, send `"folders":"*","confirm_all":true`. The 201 response
  contains the `id` and the one-time `token` value.
- `/api/v1/tokens/revoke`: send `{"id":"<regular-token-id>"}`.

Management API clients must supply an integer `ttl_hours` from 1 through 720. A child expires at the earlier of the requested deadline and its admin token’s expiry. Missing, null or invalid lifetimes return HTTP 400 with `ttl_hours_must_be_integer_1_to_720`. The human UI still supports explicit non-expiring and all-folder grants. Revoking an admin token also revokes both kinds of agent grants issued by it since the upgrade in one transaction. Historical grants have no recorded issuer. Review and revoke those individually when needed.

### Different permissions by folder

Use the usual `/api/v1/tokens/create` endpoint with a policy instead of the
uniform `folders` and `access` fields:

```json
{"label":"example agent","ttl_hours":24,"default_access":"read","confirm_all":true,"permissions":{"Agent":"read_write"}}
```

This example can read every current and future folder but can write only to
`Agent` and its subfolders. The most specific folder rule wins. Set
`default_access` to `null` and omit `confirm_all` to grant no access by default.
Overrides accept `read`, `write`, `read_write` and (with a default) `none`.
