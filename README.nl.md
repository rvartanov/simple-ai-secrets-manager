# Secrets Service

<img src="secrets_service/static/mascot.png" width="300" alt="Secrets Service-mascotte: een groene retrogeheimagent met een sleutelbos">

**Simple AI Secrets Manager · 0.0.1 bèta · [MegaVibe](https://megavibe.nl/)**

Een kleine kluis op je eigen Linux-host waarmee scripts en AI-agents tijdelijk alleen de benodigde geheimen kunnen gebruiken. De beheerder werkt in een browser; agents gebruiken een JSON-API. De dienst luistert standaard alleen lokaal. Namen en waarden van geheimen worden versleuteld opgeslagen.

[English](README.md)

## Snel beginnen

Gebruik deze snelstart voor een lokale proef met fictieve waarden. Volg voor ingebruikname de [isolatie- en sleutelvereisten](docs/operator.nl.md).

Vereisten: Linux, Python 3.10 of hoger en `cryptography` (wordt als afhankelijkheid geïnstalleerd). Open in een checkout van deze repository een privéterminal:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
STATE="$HOME/.local/state/secrets-service"
python -m secrets_service init --data "$STATE" --user admin
python -m secrets_service serve --data "$STATE"
```

Kies bij de prompt een sterke wachtwoordzin. Open op dezelfde host `http://127.0.0.1:8888/`, meld je aan, maak een map en voeg een geheim toe. Kies bij het token de kleinste rechten en benodigde mappen, stel een vervaltijd in (standaard 24 uur) of kies expliciet **Geen vervaldatum** en kopieer het token wanneer het verschijnt. Test eerst met een fictieve waarde. Lees voor toegang op afstand eerst de [beheerhandleiding](docs/operator.nl.md).

- [Introductie en grenzen](docs/intro.nl.md)
- [Beheerhandleiding](docs/operator.nl.md)
- [Agent-API](docs/api.nl.md)
- [Beveiliging en beperkingen](SECURITY.md#nederlands)
- [Wijzigingen](CHANGELOG.md#nederlands)

Dit is bètasoftware. Er is nog geen licentie gekozen. Deze repository is alleen bedoeld voor broncode, documentatie en fictieve testgegevens: commit nooit echte inloggegevens, lokale instellingen, kluisdata, back-ups of operationele geschiedenissen.

Beheerders kunnen [gewone tokens via de API beheren](docs/api.nl.md) met een apart, intrekbaar beheerderstoken.
