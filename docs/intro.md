# Introduction

[Back to README](../README.md) · [Nederlands](intro.nl.md)

Secrets Service is [MegaVibe](https://megavibe.nl/)'s small, self-hosted Simple AI Secrets Manager, version 0.0.1 beta. It separates a human operator's browser session from an agent's bearer token. A dedicated token can read an existing secret, write a secret, or do both, only in its permitted folders while it remains valid and has not been revoked.

A folder is an authorization boundary, not just a label. Select the exact folders a task needs, send the token to that task through your approved secret-delivery mechanism, and revoke it when the task ends. “All folders” is an explicit choice: it includes folders created later. Avoid it unless the workflow truly needs that reach. Use separate tokens for separate agents or jobs.

The service does not make an agent trustworthy. A client with read access can copy a retrieved value afterwards, and revocation cannot recall copies already obtained. The vault is not a replacement for a secure host, least-privilege provider credentials, encrypted backups or an independent recovery plan.

Next: [operator guide](operator.md) · [agent API](api.md) · [security model](../SECURITY.md).
