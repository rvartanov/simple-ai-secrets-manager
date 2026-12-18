# Changelog

## Unreleased

- Search by name: the vault has a search box that finds folders and secrets by name across all folders, and `POST /api/v1/search` lets an agent token find names in the folders it may read (an admin token: folder names only). Values are never searched or returned. Existing read tokens can now list all names in their folders.
- Folder API: admin tokens can create and list folders; an agent token can create subfolders of a folder it can write to.
- Access to a folder now also covers its subfolders (`Folder/child`); with per-folder rules the most specific folder wins. Before, grants were exact and did not reach subfolders.

Nederlands: zoeken op naam in de kluis en via `POST /api/v1/search` (een agenttoken alleen in mappen die het mag lezen; nooit waarden). Beheertokens kunnen mappen maken en opsommen; een agenttoken kan submappen maken in een map waarin het mag schrijven. Toegang tot een map geldt nu ook voor de submappen; bij regels per map wint de meest specifieke map.

## 0.1.0 beta 1

- Simplified mobile vault navigation, with a folder picker and clearer add, reveal and edit actions. Agent access, administrators and inactive tokens have dedicated locations. The authorization model and encrypted storage are unchanged.

Nederlands: de mobiele kluis krijgt een mapkiezer en duidelijke acties voor toevoegen, tonen en bewerken. Agenttoegang, beheertokens en verlopen tokens zijn beter gescheiden. Rechten en versleutelde opslag blijven gelijk.

[Nederlands](#nederlands)

## 0.0.1-beta.6

- Redesigned the operator workspace for desktop and mobile, including exact-item reveal and edit on demand.
- Added recent-password confirmation, stricter session handling and bounded metadata-only audit history.
- Management-issued agent tokens now require a finite lifetime; revoking their issuing admin token also revokes attributable grants. Human-issued indefinite tokens remain available.
- Added production startup checks for a separate vault master key and documented first-time setup and recovery.

## Earlier 0.0.1 beta releases

- Agent tokens can use exact-folder permission overrides and an optional default.

- Reorganized the mobile-first UI into Vault, Agent tokens, Admin tokens, and Settings.

- Added separate admin API tokens for regular-token management.

- Initial Linux release: local operator login and folder-based secrets vault.
- Agent API access with expiring or explicitly non-expiring tokens with exact-folder or explicit all-folder scope, separate read/write permissions and revocation.
- AES-GCM encryption of secret names and values at rest, optional systemd master credential and guarded private Tailscale Serve option.
- English and Dutch operator interface and documentation.

## Nederlands

### 0.0.1-beta.6

- Beheeromgeving vernieuwd voor desktop en telefoon; open en bewerk een geheim per item.
- Wachtwoordbevestiging, striktere sessies en begrensde geschiedenis zonder geheime waarden.
- Via de beheer-API uitgegeven agenttokens hebben een einddatum. Intrekking van het uitgevende beheertoken trekt de herleidbare tokens ook in. Via de menselijke interface blijven tokens zonder einddatum mogelijk.
- Productiestart vereist een afzonderlijke hoofdsleutel; installatie en herstel zijn gedocumenteerd.

### Eerdere 0.0.1-bèta's

- Agenttokens kunnen verschillende rechten per map en een optioneel standaardrecht krijgen.

- Mobiele beheeromgeving heringedeeld in Kluis, Agenttokens, Beheerderstokens en Instellingen.

- Aparte beheerderstokens toegevoegd om gewone tokens via de API te beheren.

- Eerste Linux-release: lokale beheerlogin en een kluis met mappen.
- Tijdelijke agent-API-toegang voor exacte mappen of expliciet alle mappen, met aparte lees- en schrijfrechten en intrekking.
- AES-GCM-versleuteling van opgeslagen geheimnamen en waarden, een optionele systemd-credential voor de hoofdsleutel en een afgeschermde privéoptie via Tailscale Serve.
- Engelse en Nederlandse beheerinterface en documentatie.
