# Introductie

[Terug naar README](../README.nl.md) · [English](intro.md)

Secrets Service is de kleine, zelfgehoste Simple AI Secrets Manager van [MegaVibe](https://megavibe.nl/), versie 0.0.1 bèta. De browsersessie van de beheerder staat los van het bearer-token van een agent. Een eigen token kan een bestaand geheim lezen, een geheim schrijven of beide, uitsluitend in de toegestane mappen en zolang het token geldig is.

Een map bepaalt de toegang en is niet alleen een label. Selecteer de exacte mappen die een taak nodig heeft, lever het token aan via een goedgekeurde methode voor geheimen en trek het in zodra de taak klaar is. “Alle mappen” is een expliciete keuze: deze omvat ook toekomstige mappen. Gebruik die optie alleen als een taak dat echt nodig heeft. Geef verschillende agents of taken aparte tokens.

De dienst maakt een agent niet betrouwbaar. Een client met leestoegang kan een opgehaalde waarde daarna kopiëren; intrekken haalt eerder gemaakte kopieën niet terug. De kluis vervangt geen veilige host, beperkte rechten bij de leverancier, versleutelde back-ups of een apart herstelplan.

Volgende: [beheerhandleiding](operator.nl.md) · [agent-API](api.nl.md) · [beveiligingsmodel](../SECURITY.md#nederlands).
