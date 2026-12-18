# Beheerhandleiding

[Terug naar README](../README.nl.md) · [English](operator.md)

## Vereisten voor ingebruikname

Draai de dienst onder een eigen UID zonder beheerdersrechten. Elke agent moet een andere UID hebben dan de dienst. Een agent met dezelfde UID kan bij de dienstgegevens en inloggegevens. Installeer code, Python-omgeving, afhankelijkheden en unit onder paden waarvan root eigenaar is en waarin alleen root kan schrijven. Lever de bijbehorende hoofdsleutel van 32 bytes apart aan via de systemd-credential `vault-master` en bewaar een afzonderlijk beveiligde, versleutelde sleutelback-up. Gebruik een browserprofiel dat alleen de beheerder kan gebruiken. Een gedeeld localhost-profiel biedt geen isolatie.

Configureer voor de voorbeeldunit de systemd-credential, bijvoorbeeld met `LoadCredential=vault-master:/etc/secrets-service/vault-master`. Houd de bron van de credential in eigendom van root met modus 0600, buiten de gegevensmap en de back-ups daarvan. Het standaard lokale bestand `master.key` is bedoeld voor evaluatie. Gebruikt een bestaande kluis dit bestand, controleer dan eerst afzonderlijk herstel met dezelfde sleutel voordat je de kopie in de gegevensmap uitfaseert.

Verifieer vóór de upgrade herstel van een consistente databaseback-up met de bijbehorende sleutel en beheerlogin in een geïsoleerde omgeving. Gebruik voor een bestaande kluis exact dezelfde sleutel. De eerste start migreert schema 2 naar 3. Bewaar de kopie van vóór de upgrade voor herstel met de oude versie.

### Productie-installatie en eerste aanmelding

Gebruik in een privéterminal van root een gecontroleerde wheelmap van root met de applicatie en afhankelijkheden. Installeer de voorbeeldunit vanuit de gecontroleerde broncode. Behoud bij een bestaande installatie de gegevensmap en de bron van de credential. De unit gebruikt `--production` en vereist de bijbehorende sleutel van 32 bytes voordat de gegevensmap wordt geopend.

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

Maak alleen voor een **nieuwe, lege kluis** de sleutel met de onderstaande opdracht. Lever voor een bestaande kluis de oorspronkelijke sleutel uit de beveiligde bron aan. Bewaar een gecontroleerde versleutelde back-up. Maak bij een nieuwe installatie de volgende permanente drop-in. Bestaande installaties kunnen hun gelijkwaardige credentialconfiguratie behouden.

```sh
python3 -c 'import secrets; open("/etc/secrets-service/vault-master","xb").write(secrets.token_bytes(32))'
```

`/etc/systemd/system/secrets-service.service.d/10-master.conf`

```ini
[Service]
LoadCredential=vault-master:/etc/secrets-service/vault-master
```

Maak uitsluitend voor de eerste beheerlogin als root een tijdelijke bootstrapbron en drop-in onder /run. De code verschijnt alleen in je privéterminal en verloopt na tien minuten. Houd terminalopnamen uitgeschakeld. Via het instelformulier maakt DynamicUser de login in de eigen StateDirectory aan.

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

Open `http://127.0.0.1:8888/setup` in het vertrouwde beheerprofiel op de diensthost. Voer de code en de nieuwe wachtwoordzin in. Verwijder na succes beide tijdelijke bestanden, herlaad de configuratie en herstart om de geïnjecteerde kopie te wissen. Log opnieuw in. Verloopt de code vóór gebruik, verwijder dan dezelfde tijdelijke bestanden en herhaal de bootstrap. Behoud de sleutelbron en permanente drop-in.

```sh
rm -f /run/systemd/system/secrets-service.service.d/90-bootstrap.conf /run/secrets-service-bootstrap.json
systemctl daemon-reload
systemctl restart secrets-service.service
```

## Starten en inloggen

Gebruik Linux met Python 3.10+ en installeer het project in een virtuele omgeving volgens [Snel beginnen](../README.nl.md#snel-beginnen). De onderstaande opdrachten zijn voor een lokale proef.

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

- **Kluis**: typ een deel van de naam van een map of geheim bij **Zoeken** om het in alle mappen te vinden; alleen namen worden doorzocht, nooit waarden. De zoekterm staat in het paginaadres en kan dus in de browsergeschiedenis en in logs van een gateway ervoor komen. Kies **Andere map** om te bladeren. Met **Geheim toevoegen** maak je een nieuwe naam in de geselecteerde map. Kies **Tonen en bewerken** bij het gewenste geheim om een bestaande waarde te wijzigen. Controleer de map en naam en kies opslaan of annuleren. Na opslaan zie je de lijst weer. Open het geheim opnieuw om de opgeslagen waarde te lezen.
- **Tokens**: open een token op naam en bekijk status, rechten en mappen, maak een token aan of trek het in. Onder **Geavanceerd** staat de optie voor alle mappen.
- **Beheer**: maak of trek tokens in voor de tokenbeheer-API.
- **Instellingen**: kies Nederlands of Engels, wijzig het thema of log uit.

Op de resultaatpagina zie je een nieuw token eenmalig. Gebruik **Kopieer token** of selecteer de waarde handmatig.

Met **Tokens → Rechten per map instellen** kies je per map een ander
recht. Je kunt voor andere mappen standaard alleen lezen instellen.

Elke beheersessie is gebonden aan de exacte vertrouwde origin en het peeradres bij het inloggen. HTTPS gebruikt de hostgebonden Secure-cookie `__Host-sas_session`. Bij HTTP op loopback delen poorten op dezelfde host cookies. Een andere poort op 127.0.0.1 kan de cookie ontvangen en een lokaal proces kan die bij de kluis aanbieden. Houd de overige lokale diensten en het beheerdersprofiel vertrouwd.

Openen of opslaan van een bestaande waarde vereist een wachtwoordcontrole in de afgelopen vijf minuten. Bevestig op verzoek je wachtwoord in dezelfde sessie. De oorspronkelijke eindtijd van vier uur blijft gelden. Open hetzelfde geheim opnieuw en voer de wijziging opnieuw in. Het verlopen concept vervalt zodat de dienst het nooit terugstuurt in een wachtwoordformulier of opnieuw toepast op een gewijzigde waarde. Per voortschrijdende minuut zijn er over alle beheersessies samen 12 pogingen om een geheim te tonen toegestaan. Het menselijke toevoegformulier maakt altijd een nieuwe naam aan. Een bestaande naam geeft HTTP 409. Een gemachtigde agent kan met `put` nog steeds een waarde vervangen.

Clients van de beheer-API moeten voor `ttl_hours` een geheel getal van 1 tot en met 720 opgeven. Het agenttoken verloopt op de gevraagde eindtijd of zodra het beheerderstoken verloopt, als dat eerder is. Een ontbrekende, lege (null) of ongeldige looptijd geeft HTTP 400 met `ttl_hours_must_be_integer_1_to_720`. Via de beheerinterface kun je nog steeds expliciet tokens zonder vervaldatum en voor alle mappen uitgeven. Intrekken van een beheerderstoken trekt in één transactie ook beide soorten agenttokens in die het sinds de upgrade heeft uitgegeven. Bij oudere tokens ontbreekt de uitgever. Controleer die afzonderlijk en trek ze zo nodig in.

De afgeschermde database registreert in de tabel `audit` het uitgeven en intrekken van tokens en het aanmaken, tonen en bewerken van geheimen via de beheerinterface. Elke rij bevat de Unix-tijd, een vaste actie en het type actor. Identificatoren, namen, waarden en tokens ontbreken. Mislukte pogingen, aanmeldingen, metadataweergaven en gegevenstoegang via de agent-API worden niet vastgelegd. Wie de database kan schrijven, kan de geschiedenis wijzigen. De tabel bewaart de laatste 4096 gebeurtenissen in invoervolgorde. Bij het starten vervalt oudere historie. Daarna gebeurt dit binnen de transactie van de nieuwe gebeurtenis.
