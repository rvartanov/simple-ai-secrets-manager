# Secrets Service

<img src="secrets_service/static/mascot.png" width="300" alt="Secrets Service mascot: a retro green secret agent holding a set of keys">

**Simple AI Secrets Manager · 0.0.1 beta · [MegaVibe](https://megavibe.nl/)**

A small, self-hosted vault for giving scripts and AI agents time-limited access to only the secrets they need. The human operator uses a browser; agents use a JSON API. The service runs on Linux, binds to loopback by default and stores secret names and values encrypted at rest.

[Read in Dutch / Lees in het Nederlands](README.nl.md)

## Quick start

Use this quick start for local evaluation with synthetic values. For deployment, follow the [isolation and key requirements](docs/operator.md).

Requirements: Linux, Python 3.10 or later, and `cryptography` (installed as a project dependency). In a checkout of this repository, use a private, interactive terminal:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
STATE="$HOME/.local/state/secrets-service"
python -m secrets_service init --data "$STATE" --user admin
python -m secrets_service serve --data "$STATE"
```

Choose a strong passphrase at the prompt. Open `http://127.0.0.1:8888/` on the same host, sign in, create a folder and add a secret. In the token screen, select the minimum permission and folders, set an expiry (24 hours by default) or explicitly select **No expiration**, and copy the token when shown. Test with a dummy value first. For remote use, read the [operator guide](docs/operator.md) before exposing any endpoint.

- [Introduction and scope](docs/intro.md)
- [Operator guide](docs/operator.md)
- [Agent API](docs/api.md)
- [Security and limitations](SECURITY.md)
- [Changelog](CHANGELOG.md)

This is beta software. No license has been selected. This repository is intended for code, documentation and synthetic fixtures only: never commit live credentials, local configuration, vault data, backups or operational histories.

Operators can [manage regular tokens through the API](docs/api.md) using a separate revocable admin token.
