# Operator guide

[Back to README](../README.md) · [Nederlands](operator.nl.md)

## Deployment requirements

Run the service under a dedicated unprivileged UID. Every agent must use a different UID from the service. A same-UID agent can access service state and credentials. Install the code, interpreter environment, dependencies and unit under root-owned paths writable only by root. Supply the matching 32-byte master key separately through the systemd `vault-master` credential and keep a separately protected, encrypted key backup. Use an operator-only browser profile. A localhost profile shared with an agent provides no isolation.

The sample unit needs a site-specific systemd credential configuration such as `LoadCredential=vault-master:/etc/secrets-service/vault-master`. Keep the credential source root-owned and mode 0600, outside the state directory and its backups. The default local `master.key` is for evaluation. For an existing vault using this file, verify separate recovery with the same key before retiring the colocated copy.

Before upgrading, verify isolated recovery with a consistent database backup, matching key and human login file. Supply the exact existing key for an established vault. First startup migrates schema 2 to 3. Retain the pre-upgrade copy for recovery with the old version.

### Production installation and first login

In a private root terminal, use a root-owned reviewed wheel directory containing the application and its dependencies. Install the sample unit from the reviewed checkout. For an existing installation, preserve its state directory and its credential source. The unit runs with `--production` and requires the matching 32-byte key before it opens state.

```sh
umask 022
install -d -m 0755 /opt/secrets-service
python3 -m venv /opt/secrets-service/venv
/opt/secrets-service/venv/bin/python -m pip install --no-index --find-links=/root/reviewed-wheels simple-ai-secrets-manager==0.0.1b5
install -m 0644 packaging/secrets-service.service /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/secrets-service.service.d
umask 077
install -d -m 0700 /etc/secrets-service
```

For a **new, empty vault only**, create the key with the command below. For an existing vault, provision the original key from its protected source. Keep a verified encrypted backup. For a fresh installation create the following permanent drop-in. Existing deployments can keep their equivalent credential injection.

```sh
python3 -c 'import secrets; open("/etc/secrets-service/vault-master","xb").write(secrets.token_bytes(32))'
```

`/etc/systemd/system/secrets-service.service.d/10-master.conf`

```ini
[Service]
LoadCredential=vault-master:/etc/secrets-service/vault-master
```

Only for the first human login, create a temporary bootstrap source and drop-in under /run as root. The code appears only on your private terminal and expires after ten minutes. Keep it out of terminal recordings. DynamicUser creates the login in its own StateDirectory through the setup form.

```sh
umask 077
python3 - <<'PYCODE'
import json, secrets, time
code = secrets.token_urlsafe(24)
with open("/run/secrets-service-bootstrap.json", "x") as f:
    json.dump({"code": code, "expires": int(time.time()) + 600}, f)
with open("/dev/tty", "w") as tty:
    print(code, file=tty)
PYCODE
install -d -m 0755 /run/systemd/system/secrets-service.service.d
cat > /run/systemd/system/secrets-service.service.d/90-bootstrap.conf <<'UNIT'
[Service]
LoadCredential=bootstrap:/run/secrets-service-bootstrap.json
UNIT
systemctl daemon-reload
systemctl restart secrets-service.service
```

Open `http://127.0.0.1:8888/setup` in the trusted operator profile on the service host. Submit the code and new passphrase. After success remove both temporary files, reload and restart to clear the injected copy. Sign in again. If setup expires before submission, remove the same temporary files and repeat the bootstrap. Keep the master source and permanent drop-in.

```sh
rm -f /run/systemd/system/secrets-service.service.d/90-bootstrap.conf /run/secrets-service-bootstrap.json
systemctl daemon-reload
systemctl restart secrets-service.service
```

## Start and sign in

Use Linux with Python 3.10+ and install the project in a virtual environment as shown in the [quick start](../README.md#quick-start). The commands below are for local evaluation.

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

- **Vault**: type part of a folder or secret name in **Search** to find it across all folders; only names are searched, never values. The search term is part of the page address, so it can show up in browser history and in the logs of a gateway in front. Choose **Switch folder** to browse. **Add secret** creates a new name in the selected folder. To update an existing item, choose **Reveal and edit** on its row. Check the folder and name, then save or cancel. Saving returns to the masked folder list. Open the item again to read the saved value.
- **Tokens**: open a token by name to see status, permissions and folder access, create a scoped token, or revoke one. The all-folders option is under **Advanced**.
- **Admin**: create or revoke credentials for the token-management API.
- **Settings**: select English or Dutch, choose a theme, or sign out.

The result page shows a new token once; use **Copy token** or select the value manually.

Choose **Tokens → Set folder permissions** to use an individual
permission per folder, with an optional read-only default for other folders.

Each human session is bound to the exact trusted origin and peer at login. HTTPS uses the host-only Secure cookie `__Host-sas_session`. Cookies on HTTP loopback are shared across ports on the same host. Another port on 127.0.0.1 can receive the cookie and a local process can present it at the vault. Keep other local services and the operator profile trusted.

Opening or saving an existing value requires a password verified within the last five minutes. Confirm your password in the same session when prompted. The original four-hour deadline stays in effect. Reopen the exact item and enter the edit again. The expired draft is discarded so the service never returns it in a password form or replays it against a changed value. The service allows 12 reveal attempts per rolling minute across operator sessions. The human add form always creates a new name. An existing name returns HTTP 409. An authorized agent can still replace a value with `put`.

Management API clients must supply an integer `ttl_hours` from 1 through 720. A child expires at the earlier of the requested deadline and its admin token’s expiry. Missing, null or invalid lifetimes return HTTP 400 with `ttl_hours_must_be_integer_1_to_720`. The human UI still supports explicit non-expiring and all-folder grants. Revoking an admin token also revokes both kinds of agent grants issued by it since the upgrade in one transaction. Historical grants have no recorded issuer. Review and revoke those individually when needed.

The owner-private database records successful grant issuance and revocation, human secret creation, reveal and edit in the `audit` table. Rows contain Unix time, a fixed action and the actor class. They omit identifiers, names, values and bearers. This history excludes failed attempts, logins, metadata views and agent data access. Anyone with database write access can change the history. The table retains the newest 4,096 events in insertion order. Startup trims older history, and subsequent writes trim within the event transaction.
