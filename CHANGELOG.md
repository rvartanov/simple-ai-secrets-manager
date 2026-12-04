# Changelog

[Nederlands](#nederlands)

## 0.0.1 beta

- Agent tokens can use exact-folder permission overrides and an optional default.

- Reorganized the mobile-first UI into Vault, Agent tokens, Admin tokens, and Settings.

- Added separate admin API tokens for regular-token management.

- Initial Linux release: local operator login and folder-based secrets vault.
- Agent API access with expiring or explicitly non-expiring tokens with exact-folder or explicit all-folder scope, separate read/write permissions and revocation.
- AES-GCM encryption of secret names and values at rest, optional systemd master credential and guarded private Tailscale Serve option.
- English and Dutch operator interface and documentation.

## Nederlands

### 0.0.1 bèta

- Agenttokens kunnen verschillende rechten per map en een optioneel standaardrecht krijgen.

- Mobiele beheeromgeving heringedeeld in Kluis, Agenttokens, Beheerderstokens en Instellingen.

- Aparte beheerderstokens toegevoegd om gewone tokens via de API te beheren.

- Eerste Linux-release: lokale beheerlogin en een kluis met mappen.
- Tijdelijke agent-API-toegang voor exacte mappen of expliciet alle mappen, met aparte lees- en schrijfrechten en intrekking.
- AES-GCM-versleuteling van opgeslagen geheimnamen en waarden, een optionele systemd-credential voor de hoofdsleutel en een afgeschermde privéoptie via Tailscale Serve.
- Engelse en Nederlandse beheerinterface en documentatie.
