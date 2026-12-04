# Security

[Nederlands](#nederlands)

Secrets Service is beta software for a **trusted Linux host**, not a public internet credential service. Keep it on loopback or use the guarded private Tailscale Serve setup in the [operator guide](docs/operator.md). Do not publish it through Funnel or an open reverse proxy.

Secret names and values are encrypted at rest with AES-GCM. The service needs the key and plaintext in memory to fulfill an authorized request. Disk encryption in this app does not protect against root, a compromised runtime or service-user access, an untrusted local proxy, an authorized agent that copies a response, or capture of host memory. A local master file is owner-private by default; a systemd deployment can inject a 32-byte `vault-master` credential. Keep the matching key safe and separate from ordinary source and database exports.

Prefer expiring tokens with exact folders; select **No expiration** only for a long-running integration, and revoke or rotate the token when appropriate. For all tokens, use exact folders and the smallest operation permissions. “All folders” extends to folders created later. Do not use the operator password or browser cookies in scripts. Revoke an exposed token and rotate any underlying secrets it may have retrieved. Do not log or publish secret values, tokens, private keys, live folders, raw configuration, backups, histories or diagnostic dumps.

Report vulnerabilities privately through an established MegaVibe contact channel, not a public issue containing exploit details or sensitive material. Provide a minimal reproduction with dummy values; never send a live vault, credentials, or key.

## Nederlands

Secrets Service is bètasoftware voor een **vertrouwde Linux-host**, geen publieke internetdienst voor inloggegevens. Houd de dienst op loopback of gebruik de afgeschermde privéoptie via Tailscale Serve uit de [beheerhandleiding](docs/operator.nl.md). Publiceer de dienst niet via Funnel of een open omgekeerde proxy.

Namen en waarden van geheimen worden versleuteld opgeslagen met AES-GCM. De dienst heeft bij een toegestane aanvraag de sleutel en onversleutelde waarde in het geheugen nodig. De versleutelde opslag beschermt niet tegen root, een gecompromitteerde runtime of dienstgebruiker, een onvertrouwde lokale proxy, een gemachtigde agent die een antwoord kopieert of het uitlezen van hostgeheugen. Het lokale sleutelbestand is standaard alleen voor de eigenaar toegankelijk. Via systemd kun je een `vault-master` van 32 bytes aanbieden. Bewaar de passende sleutel veilig en los van gewone broncode en database-exports.

Gebruik tijdelijke tokens voor exacte mappen en zo beperkt mogelijke rechten. “Alle mappen” omvat ook toekomstige mappen. Gebruik het beheerderswachtwoord of browsercookies niet in scripts. Trek een uitgelekt token in en vernieuw ook alle onderliggende geheimen die ermee opgehaald kunnen zijn. Log of publiceer geen waarden, tokens, privésleutels, live-mappen, ruwe instellingen, back-ups, geschiedenissen of diagnosedumps.

Meld kwetsbaarheden via een bestaand privékanaal van MegaVibe. Zet geen gevoelige informatie of details waarmee misbruik mogelijk is in een openbaar issue. Gebruik fictieve waarden voor een minimale reproductie en stuur nooit een echte kluis, sleutel of inloggegeven mee.
