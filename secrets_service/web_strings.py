"""Small web/authentication text catalog; always return an explicit EN/NL label."""
EN={
 "Inloggen":"Sign in",
 "Beheer je mappen en geef agents alleen toegang tot wat nodig is.":"Manage folders and give agents only the access they need.",
 "Gebruikersnaam":"Username","Wachtwoord":"Password",
 "Beheerlogin instellen":"Set up administrator login",
 "Nieuwe wachtwoordzin (minstens 16 tekens)":"New password (at least 16 characters)",
 "Herhaal je wachtwoord":"Confirm password",
 "Eenmalige installatiecode":"One-time setup code",
 "Beheerlogin aanmaken":"Create administrator",
 "Deze ingang is niet toegestaan.":"This access point is not allowed.",
 "Bestand niet beschikbaar.":"File unavailable.",
 "Niet gevonden.":"Not found.",
 "De kluis is tijdelijk niet beschikbaar.":"The vault is temporarily unavailable.",
 "Open de beheerpagina opnieuw.":"Open the management page again.",
 "Instellen is niet beschikbaar.":"Setup is unavailable.",
 "Te veel pogingen. Wacht even.":"Too many attempts. Try again shortly.",
 "Controleer de eenmalige code en beide wachtwoorden.":"Check the one-time code and both passwords.",
 "Aanmelding niet gelukt. Controleer je gegevens of probeer straks opnieuw.":"Sign-in failed. Check your details or try again shortly.",
 "Sessie of formulier is verlopen. Open de pagina opnieuw.":"The session or form expired. Open the page again.",
 "Map aangemaakt.":"Folder created.",
 "Geheim opgeslagen.":"Secret saved.",
 "Token aangemaakt. Dit is de enige keer dat je de waarde ziet.":"Token created. This is the only time its value is shown.",
 "Token ingetrokken.":"Token revoked.",
 "Niet verwerkt. Controleer map, naam en looptijd.":"Not processed. Check folder, name and duration.",
 "Controleer de invoer.":"Check the form.",
 "Ongeldige invoer.":"Invalid input.",
}


def text(value,lang):
    return EN.get(value,value) if lang=="en" else value
