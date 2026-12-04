# Agent API

[Back to README](../README.md) · [Nederlands](api.nl.md)

Use an agent token issued by the human operator. Both endpoints take JSON over HTTP POST, with `Content-Type: application/json` and `Authorization: Bearer <agent token>`. The API is for programmatic clients; do not add a browser `Origin` header or send a human session cookie. Do not log request headers, request bodies or read results. Run locally or use an approved private HTTPS route.

| Method and path | Exact fields (strings) | Successful response |
| --- | --- | --- |
| `POST /api/v1/get` | `folder`, `name` | `200 {"value":"…"}` |
| `POST /api/v1/put` | `folder`, `name`, `value` | `200 {"saved":true}` |

Folders and names are authorization-sensitive: use their exact names and do not expect discovery, wildcard folders or folder creation over the agent API. `put` can replace an existing value. A write-only token cannot read it back; prefer separate read and write tokens unless the job needs both.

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
  Rights are `read`, `write` or `read_write`; use `null` for no expiration. For every
  current and future folder, send `"folders":"*","confirm_all":true`. The 201 response
  contains the `id` and the one-time `token` value.
- `/api/v1/tokens/revoke`: send `{"id":"<regular-token-id>"}`.

Revoking an admin token in the human UI does not automatically revoke regular
tokens it already created; revoke those separately if needed.

### Different permissions by folder

Use the usual `/api/v1/tokens/create` endpoint with a policy instead of the
uniform `folders` and `access` fields:

```json
{"label":"example agent","ttl_hours":24,"default_access":"read","confirm_all":true,"permissions":{"Agent":"read_write"}}
```

This example can read every current and future folder but can write only to
`Agent`. Folder overrides are exact: they do not carry to subfolders. Set
`default_access` to `null` and omit `confirm_all` to grant no access by default.
Overrides accept `read`, `write`, `read_write` and (with a default) `none`.
