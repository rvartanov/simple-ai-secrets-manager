# Operator guide

[Back to README](../README.md) · [Nederlands](operator.nl.md)

## Start and sign in

Use Linux with Python 3.10+ and install the project in a virtual environment as shown in the [quick start](../README.md#quick-start). Run with a dedicated, unprivileged user when possible.

```sh
STATE="$HOME/.local/state/secrets-service"
python -m secrets_service init --data "$STATE" --user admin
python -m secrets_service serve --data "$STATE" --port 8888
```

Initialize from a private, interactive terminal. The username defaults to `admin`; the passphrase is entered twice and is never echoed. Use at least 16 characters. Keep the service data directory owner-only (mode 0700). The default is `~/.local/state/secrets-service`. The built-in server binds to `127.0.0.1`; use the literal address in the browser.

The human UI uses a password and a session cookie. It defaults to Dutch when the browser's preferred language is Dutch, otherwise English; choose either language in settings. Browser cookies are not agent credentials.

## Folders and agent tokens

1. Create a folder and use dummy secrets for the first test.
2. Create one token per agent or job. Select one or multiple **exact** folders. Choose all folders only if the agent should also access **future folders**.
3. Choose `read`, `write` or `read_write` and an expiry of **1–720 hours** (default 24), or explicitly select **No expiration** for a long-running integration. A write-only token cannot read values.
4. Copy the full token once at creation. Use your approved secure delivery mechanism; do not put it in chat, in Git or in logs. The token list is not a way to retrieve a lost token.
5. Revoke a finished or exposed token in the UI and issue a new one if needed. If a reader retrieved a value before revocation, rotate that underlying value at its provider if exposure is suspected.

## Optional private Tailscale Serve access

Only configure this on a trusted host with private **Tailscale Serve**, not public Funnel. Configure Serve separately to proxy HTTPS to the existing loopback listener. Supply both flags:

```sh
python -m secrets_service serve --data "$STATE" --port 8888 \
  --trusted-serve-host example-host.example-tailnet.ts.net \
  --trusted-device-file /path/to/private-allowed-devices
```

Use the **exact HTTPS authority** (hostname and port if non-default) ending in `.ts.net`, without a scheme or path. The device file contains only approved client IP addresses, whitespace-separated, with no comments; keep it private, tightly controlled and outside Git. The app expects the exact authority, HTTPS forwarding metadata and an allowed source address from the local proxy. Keep tailnet ACLs or grants limited too. Do not place an untrusted process or arbitrary reverse proxy in front; the service cannot cryptographically attest to forwarding headers from another local process.

## Key handling and backups

By default the service keeps the vault master in an owner-private local file. A systemd deployment can inject an **exactly 32-byte** credential named `vault-master` through systemd's credential directory. Provide that credential before initializing the vault's storage mode in production; do not swap a different master into an existing vault. Preserve the matching key and database in a controlled backup/recovery arrangement; losing the key makes the encrypted records unreadable. Keep backup copies encrypted and test recovery in an isolated location without replacing live data.

The [security model](../SECURITY.md) explains what this does and does not protect.

Operators can [manage regular tokens through the API](api.md) using a separate revocable admin token.

### Find your way around

- **Vault**: open or create a folder, then add or replace a named secret.
- **Agent tokens**: see status, permissions and folder access, create a scoped token, or revoke one. The all-folders option is under **Advanced**.
- **Admin tokens**: create or revoke credentials for the token-management API.
- **Settings**: select English or Dutch, choose a theme, or sign out.

The result page shows a new token once; use **Copy token** or select the value manually.

Choose **Agent tokens → Set folder permissions** to use an individual
permission per folder, with an optional read-only default for other folders.
