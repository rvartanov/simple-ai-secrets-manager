# Beheerhandleiding

[Terug naar README](../README.nl.md) · [English](operator.md)

## Starten en inloggen

Gebruik Linux met Python 3.10+ en installeer het project in een virtuele omgeving volgens [Snel beginnen](../README.nl.md#snel-beginnen). Gebruik zo mogelijk een eigen gebruiker zonder beheerdersrechten.

```sh
STATE="$HOME/.local/state/secrets-service"
python -m secrets_service init --data "$STATE" --user admin
python -m secrets_service serve --data "$STATE" --port 8888
```

Voer de installatie uit in een privéterminal. De standaard gebruikersnaam is `admin`. Je typt de wachtwoordzin twee keer; deze wordt niet weergegeven. Kies minstens 16 tekens. De datamap is uitsluitend toegankelijk voor de eigenaar (modus 0700). De standaardmap is `~/.local/state/secrets-service`. De server luistert op `127.0.0.1`; gebruik in de browser letterlijk dat adres.

De beheerinterface gebruikt een wachtwoord en een sessiecookie. Is Nederlands de voorkeurstaal van de browser, dan start de interface in het Nederlands; anders in het Engels. In de instellingen kun je beide kiezen. Een browsercookie geeft geen toegang tot de agent-API.

## Mappen en agenttokens

1. Maak een map en gebruik fictieve geheimen voor de eerste test.
2. Maak één token per agent of taak. Selecteer één of meer **exacte** mappen. Kies alleen alle mappen als de agent ook **toekomstige mappen** moet kunnen gebruiken.
3. Kies `read` (lezen), `write` (schrijven) of `read_write` (beide) en een vervaltijd van **1–720 uur** (standaard 24), of kies expliciet **Geen vervaldatum** voor een vaste koppeling. Een schrijftoken kan geen waarden uitlezen.
4. Kopieer het volledige token één keer bij het aanmaken. Gebruik je goedgekeurde methode voor het delen van geheimen. Zet het niet in chat, Git of logs. Een verloren token kun je niet opnieuw uit de lijst opvragen.
5. Trek een afgerond of blootgesteld token in de interface in en maak zo nodig een nieuw. Als een client al een waarde heeft opgehaald en die mogelijk is uitgelekt, vernieuw dan ook de onderliggende waarde bij de aanbieder.

## Optioneel: privétoegang via Tailscale Serve

Configureer dit alleen op een vertrouwde host met privé **Tailscale Serve**, niet met publieke Funnel. Stel Serve apart in om HTTPS door te sturen naar de bestaande lokale server. Geef beide opties op:

```sh
python -m secrets_service serve --data "$STATE" --port 8888 \
  --trusted-serve-host example-host.example-tailnet.ts.net \
  --trusted-device-file /path/to/private-allowed-devices
```

Gebruik de **exacte HTTPS-hostnaam** met poort wanneer die afwijkt, eindigend op `.ts.net` en zonder schema of pad. De apparaatlijst bevat alleen IP-adressen van goedgekeurde clients, gescheiden door witruimte en zonder commentaar. Bewaar deze privé, beperk wie haar mag aanpassen en houd haar buiten Git. De app verwacht de exacte host, HTTPS-doorstuurgegevens en een toegestaan bronadres afkomstig van de lokale proxy. Beperk ook de Tailnet-ACL’s of grants. Zet geen onvertrouwd proces of willekeurige omgekeerde proxy ervoor: de dienst kan doorstuurheaders van een ander lokaal proces niet cryptografisch verifiëren.

## Sleutelbeheer en back-ups

Standaard bewaart de dienst de kluissleutel in een lokaal bestand dat alleen de eigenaar kan lezen. Een systemd-implementatie kan via de credentialmap van systemd een credential genaamd `vault-master` van **exact 32 bytes** aanbieden. Kies die opslagwijze voordat je de productiekluis initialiseert; zet niet zomaar een andere hoofdsleutel in een bestaande kluis. Neem de passende sleutel en database op in een gecontroleerd back-up- en herstelplan. Zonder die sleutel zijn de versleutelde gegevens niet leesbaar. Versleutel back-ups en test herstel op een geïsoleerde plek zonder live-gegevens te vervangen.

Het [beveiligingsmodel](../SECURITY.md#nederlands) legt uit wat dit wel en niet beschermt.

Beheerders kunnen [gewone tokens via de API beheren](api.nl.md) met een apart, intrekbaar beheerderstoken.

### Wegwijs in de interface

- **Kluis**: open of maak een map en voeg een geheim toe of vervang het op naam.
- **Agenttokens**: bekijk status, rechten en mappen, maak een token aan of trek het in. Onder **Geavanceerd** staat de optie voor alle mappen.
- **Beheerderstokens**: maak of trek tokens in voor de tokenbeheer-API.
- **Instellingen**: kies Nederlands of Engels, wijzig het thema of log uit.

Op de resultaatpagina zie je een nieuw token eenmalig. Gebruik **Kopieer token** of selecteer de waarde handmatig.

Met **Agenttokens → Rechten per map instellen** kies je per map een ander
recht. Je kunt voor andere mappen standaard alleen lezen instellen.
