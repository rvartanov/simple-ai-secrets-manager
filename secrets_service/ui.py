"""Private, server-rendered human interface. No client-side token storage."""
from datetime import datetime, timezone
from html import escape
from time import time
from urllib.parse import urlencode

from .ui_strings import EN


VIEWS = ("vault", "search", "add", "agents", "new", "all", "policy", "admins", "admin-new", "settings")

# Three destinations (a bottom bar on a phone). Admin tokens sit under Settings, apart from
# the everyday vault and agent-access work.
DESTINATIONS = (("vault", "Kluis"), ("agents", "Agenttoegang"), ("settings", "Instellingen"))
SECTION = {"vault": "vault", "search": "vault", "add": "vault", "edit": "vault",
           "agents": "agents", "new": "agents", "all": "agents", "policy": "agents",
           "settings": "settings", "admins": "settings", "admin-new": "settings"}
PARENT = {"search": "vault", "add": "vault", "edit": "vault", "new": "agents", "all": "agents", "policy": "agents",
          "admins": "settings", "admin-new": "admins"}
TITLES = {"vault": "Kluis", "search": "Zoeken", "add": "Geheim toevoegen", "edit": "Geheim bewerken",
          "agents": "Toegang voor agents", "new": "Agenttoken maken", "all": "Token voor alle mappen maken",
          "policy": "Rechten per map", "admins": "Beheerderstokens", "admin-new": "Beheerderstoken maken",
          "settings": "Instellingen"}
INTROS = {"agents": "Geef een app of agent toegang tot de mappen die hij nodig heeft.",
          "new": "Geef alleen toegang tot de aangevinkte mappen.",
          "all": "Dit token geldt voor alle huidige én toekomstige mappen.",
          "policy": "Kies per map of het token mag lezen, schrijven of allebei.",
          "admins": "Beheer toegang tot de tokenbeheer-API.",
          "settings": "Kies je taal en weergave of log uit."}
TASKS = ("add", "edit", "new", "all", "policy", "admin-new", "settings")
RIGHTS = {"read": "Lezen", "write": "Schrijven", "read_write": "Lezen en schrijven", "none": "Geen toegang"}
ADMIN_RISK = "Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer."


def _escape(value):
    return escape(str(value), quote=True)


def _hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{_escape(value)}">'


def _expiry(value, t, lang):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC" if lang == "en" else "%d-%m-%Y %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            return t("Geen geldige datum")
    return _escape(value) if value else t("Niet opgegeven")


def route(view="vault", folder=""):
    values = {}
    if view != "vault":
        values["view"] = view
    if folder:
        values["folder"] = folder
    return "/?" + urlencode(values) if values else "/"


def _link(view, label, folder="", primary=False):
    return f'<a class="action {"primary" if primary else "secondary"}" href="{_escape(route(view,folder))}">{label}</a>'


def _actions(*links):
    return '<div class="actions">' + "".join(links) + '</div>'


def _issued(issued, t, view):
    if not issued:
        return ""
    token_id, raw = issued
    return ('<section class="notice success issued" aria-labelledby="issued-heading">'
            f'<h2 id="issued-heading">{t("Nieuw toegangstoken")}</h2>'
            f'<p><strong>{t("Kopieer dit token voordat je de pagina sluit.")}</strong></p>'
            f'<code id="issued-value" aria-label="{t("Eenmalig getoond toegangstoken")}">{_escape(raw)}</code>'
            '<div class="copy-row">'
            f'<button type="button" class="primary" id="copy-issued" hidden data-ok="{t("Gekopieerd.")}" '
            f'data-fail="{t("Kopiëren is niet gelukt. Selecteer de waarde handmatig.")}">{t("Kopieer token")}</button>'
            '<span id="copy-status" role="status"></span></div><script src="/static/copy-issued.js" defer></script>'
            f'<p class="hint">{t("Geef het alleen aan de bedoelde app of AI-agent en deel het niet in gewone chat.")}</p>'
            f'<p class="hint">{t("Token-ID")}: <code>{_escape(token_id)}</code></p>'
            + _actions(_link(view, t("Gereed"))) + '</section>')


def _picker(folders, selected, t):
    """Open another folder with the phone's own picker. A plain GET; no script needed."""
    if not folders or (len(folders) < 2 and selected in folders):
        return ""
    options = "".join(f'<option value="{_escape(f)}"{" selected" if f == selected else ""}>{_escape(f)}</option>'
                      for f in folders)
    return ('<form class="picker" method="get" action="/">'
            f'<label for="folder-pick">{t("Andere map openen")}</label>'
            f'<div class="picker-row"><select id="folder-pick" name="folder">{options}</select>'
            f'<button type="submit">{t("Openen")}</button></div></form>')


def _search_form(t, query=""):
    """A plain GET search over names. Values are never searched."""
    return ('<form class="search" method="get" action="/" role="search">' + _hidden("view", "search")
            + f'<label for="vault-search">{t("Zoek op naam van map of geheim")}</label>'
            '<div class="picker-row"><input id="vault-search" name="q" type="search" maxlength="128" '
            f'value="{_escape(query)}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" '
            'enterkeyhint="search" aria-describedby="vault-search-hint">'
            f'<button type="submit">{t("Zoeken")}</button></div>'
            f'<p class="hint" id="vault-search-hint">{t("Alleen namen worden doorzocht, nooit waarden.")}</p></form>')


def _reveal(csrf, folder, name, t):
    return ('<form method="post" action="/secrets/reveal">' + _hidden("csrf", csrf)
            + _hidden("folder", folder) + _hidden("name", name)
            + f'<button type="submit" aria-label="{t("{name} tonen en bewerken", name=name)}">'
            f'{t("Tonen en bewerken")}</button></form>')


def _search(csrf, search, t):
    query, folders, items, truncated = search
    body = _search_form(t, query)
    if not query:
        return f'<section class="ds-card">{body}</section>'
    if not folders and not items:
        return (f'<section class="ds-card">{body}</section><section class="ds-card empty-state" role="status">'
                f'<h2>{t("Niets gevonden voor {query}.", query=query)}</h2>'
                f'<p>{t("Probeer een deel van de naam, bijvoorbeeld één woord.")}</p></section>')
    out = f'<section class="ds-card">{body}</section>'
    if folders:
        links = "".join(f'<li><a href="{_escape(route("vault", f))}">{_escape(f)}</a></li>' for f in folders)
        out += (f'<section class="ds-card" aria-labelledby="found-folders"><h2 id="found-folders">'
                f'{t("Mappen")} ({len(folders)})</h2><ul class="rows">{links}</ul></section>')
    if items:
        rows = "".join(
            f'<li class="secret-row"><span class="secret-name">{_escape(name)}'
            f'<a class="sub" href="{_escape(route("vault", folder))}">{_escape(folder)}</a></span>'
            + _reveal(csrf, folder, name, t) + '</li>' for folder, name in items)
        out += (f'<section class="ds-card" aria-labelledby="found-items"><h2 id="found-items">'
                f'{t("Geheimen")} ({len(items)})</h2><ul class="rows">{rows}</ul></section>')
    if truncated:
        out += f'<p class="hint" role="status">{t("Alleen de eerste resultaten staan hier. Maak je zoekterm preciezer.")}</p>'
    return out


def _vault(csrf, folders, selected, names, t):
    creation = (
        '<form method="post" action="/folders" autocomplete="off">' + _hidden("csrf", csrf)
        + f'<label for="new-folder">{t("Naam van de map")}</label>'
        '<input id="new-folder" name="name" maxlength="128" required autocapitalize="off" autocorrect="off" '
        'spellcheck="false" aria-describedby="new-folder-hint">'
        + f'<p class="hint" id="new-folder-hint">{t("Een map bundelt geheimen, bijvoorbeeld per project. Agents krijgen toegang per map.")}</p>'
        + f'<button class="primary" type="submit">{t("Map maken")}</button></form>')
    if not folders:
        return (f'<section class="ds-card empty-state" aria-labelledby="start-heading">'
                f'<h2 id="start-heading">{t("Er zijn nog geen mappen.")}</h2>'
                f'<p>{t("Maak eerst een map. Daarna kun je een geheim opslaan of een agent toegang geven.")}</p>'
                f'{creation}</section>')
    new_folder = (f'<details class="ds-card ds-collapsible new-folder"><summary>{t("Nieuwe map")}</summary>'
                  f'{creation}</details>')
    if selected not in folders:
        return f'<p class="notice error" role="alert">{t("Map niet beschikbaar.")}</p>' + new_folder
    add = _link("add", t("Geheim toevoegen"), selected, primary=True)
    if names:
        rows = "".join(
            f'<li class="secret-row"><span class="secret-name">{_escape(name)}</span>'
            + _reveal(csrf, selected, name, t) + '</li>' for name in names)
        secrets = (_actions(add) + '<section class="ds-card" aria-labelledby="secrets-heading">'
                   f'<h2 id="secrets-heading">{t("Geheimen")} ({len(names)})</h2>'
                   f'<p class="hint">{t("Alleen namen worden getoond. Open een geheim om de waarde te zien of te wijzigen.")}</p>'
                   f'<ul class="rows">{rows}</ul></section>')
    else:
        secrets = ('<section class="ds-card empty-state" aria-labelledby="secrets-heading">'
                   f'<h2 id="secrets-heading">{t("In deze map is nog niets opgeslagen.")}</h2>'
                   f'<p>{t("Voeg het eerste geheim toe. Hier zie je alleen de naam; de waarde zie je pas als je het geheim opent.")}</p>'
                   + _actions(add) + '</section>')
    access = ('<section class="ds-card" aria-labelledby="access-heading">'
              f'<h2 id="access-heading">{t("Toegang voor agents")}</h2>'
              f'<p>{t("Geef een agent of app toegang tot deze map. Daarna kies je wat hij mag en hoe lang.")}</p>'
              + _actions(_link("new", t("Toegang geven tot deze map"), selected)) + '</section>')
    return secrets + access + new_folder


def _secret_form(csrf, folder, t, editor=None):
    editing = editor is not None
    if editing:
        name, value, binding, encoded = editor
        fields = (_hidden("name", name) + _hidden("binding", binding)
                  + f'<p class="field-label">{t("Naam")}</p><h2 class="secret-name">{_escape(name)}</h2>'
                  + f'<p class="hint">{t("De waarde staat nu zichtbaar op je scherm. Kies Annuleren als je niets wilt wijzigen.")}</p>')
        if encoded:
            fields += f'<p class="notice">{t("Deze waarde bevat speciale tekens. Bewerk de tekst als JSON-string.")}</p>'
    else:
        value = ""
        fields = (_hidden("mode", "create") + f'<label for="name">{t("Naam")}</label>'
                  '<input id="name" name="name" maxlength="128" required autocapitalize="off" autocorrect="off" '
                  'spellcheck="false" aria-describedby="name-hint">'
                  f'<p class="hint" id="name-hint">{t("Agents halen de waarde op met deze naam, bijvoorbeeld API_KEY.")} '
                  f'{t("Bestaat de naam al in deze map? Open dan dat geheim om het te wijzigen.")}</p>')
    path = "/secrets/update" if editing else "/secrets"
    required = "" if editing else " required"
    return (f'<section class="ds-card"><form method="post" action="{path}" autocomplete="off">'
            + _hidden("csrf", csrf) + _hidden("folder", folder) + fields
            + f'<label for="secret-value">{t("Geheime waarde")}</label>'
            + f'<textarea id="secret-value" name="value" autocomplete="off" autocapitalize="off" autocorrect="off" '
              f'spellcheck="false"{required}>\n{_escape(value)}</textarea>'
            + f'<div class="actions"><button class="primary" type="submit">{t("Geheim opslaan")}</button>'
            + _link("vault", t("Annuleren"), folder) + '</div></form></section>')


def _token_row(csrf, token, t, lang, admin, now):
    revoked = bool(token.get("revoked"))
    expiry = token.get("expires_at", token.get("expires"))
    expired = isinstance(expiry, (int, float)) and expiry <= now
    label = token.get("label") or token["id"]
    badge, tone = (("Ingetrokken", "") if revoked else ("Verlopen", " warn") if expired else ("Actief", " ok"))
    timing = (t("Geen vervaldatum") if token.get("never_expires") is True
              else t("Geldig tot") + ": " + _expiry(expiry, t, lang))
    facts = [f'{t("Token-ID")}: <code>{_escape(token["id"])}</code>', timing]
    summary = timing
    if not admin:
        rules = token.get("permissions")
        if rules:
            default = t(RIGHTS.get(token.get("default_access"), "Geen toegang"))
            facts.append(f'{t("Standaard voor andere mappen")}: {default}')
            facts += [f'{_escape(folder)}: {t(RIGHTS.get(access, "Onbekend"))}' for folder, access in rules.items()]
            summary = t("Rechten per map")
        else:
            token_folders = token.get("folders") or [token.get("folder", "")]
            scope = (t("Alle mappen, ook toekomstige") if token.get("all_folders")
                     else ", ".join(_escape(x) for x in token_folders))
            right = t(RIGHTS.get(token.get("access"), "Onbekend"))
            facts += [f'{t("Recht")}: {right}', f'{t("Bereik")}: {scope}']
            summary = f'{right} · {scope}'
    revoke_notice = ("Ook bijbehorende agenttokens die sinds de upgrade zijn uitgegeven worden ingetrokken."
                     if admin else "Dit stopt toegang via dit token direct.")
    action = "" if revoked or expired else (
        f'<details class="ds-collapsible revoke"><summary>{t("Token {label} intrekken", label=label)}</summary>'
        f'<form method="post" action="{"/admin-revoke" if admin else "/revoke"}">'
        + _hidden("csrf", csrf) + _hidden("id", token["id"])
        + f'<p class="hint">{t(revoke_notice)}</p>'
        f'<button class="danger" type="submit" aria-label="{t("Token {label} intrekken", label=label)}">'
        f'{t("Bevestig intrekken")}</button></form></details>')
    return (f'<li><details class="ds-collapsible token-row"><summary><span class="row-what">'
            f'<strong>{_escape(label)}</strong><span class="sub">{summary}</span></span>'
            f'<span class="chip{tone}">{t(badge)}</span></summary><div class="row-panel">'
            '<ul class="facts">' + "".join(f'<li>{fact}</li>' for fact in facts) + '</ul>'
            f'{action}</div></details></li>')


def _records(csrf, tokens, t, lang, admin=False):
    if not tokens:
        return f'<p class="muted">{t("Er zijn nog geen tokens van dit type.")}</p>'
    now = time()
    active, inactive = [], []
    for token in tokens:
        expiry = token.get("expires_at", token.get("expires"))
        ended = bool(token.get("revoked")) or (isinstance(expiry, (int, float)) and expiry <= now)
        (inactive if ended else active).append(_token_row(csrf, token, t, lang, admin, now))
    listing = (f'<ul class="token-list">{"".join(active)}</ul>' if active
               else f'<p class="muted">{t("Geen actieve tokens.")}</p>')
    if inactive:
        listing += (f'<details class="ds-collapsible ended"><summary>'
                    f'{t("Ingetrokken of verlopen ({count})", count=len(inactive))}</summary>'
                    f'<ul class="token-list">{"".join(inactive)}</ul></details>')
    return listing


def _label_field(t):
    return (f'<label for="label">{t("Label voor de agent of app")}</label>'
            '<input id="label" name="label" maxlength="128" required autocorrect="off" spellcheck="false" '
            'aria-describedby="label-hint">'
            f'<p class="hint" id="label-hint">{t("Bijvoorbeeld de naam van de agent of app. Zo herken je het token later.")}</p>')


def _access_choices(t):
    options = (("read", "Lezen", "Waarden ophalen. Niets wijzigen."),
               ("write", "Schrijven", "Waarden opslaan of vervangen, zonder ze te kunnen lezen."),
               ("read_write", "Lezen en schrijven", "Waarden ophalen en opslaan."))
    return (f'<fieldset><legend>{t("Wat mag dit token doen?")}</legend><div class="choices">'
            + "".join(f'<label class="choice"><input type="radio" name="access" value="{key}"'
                      f'{" checked" if key == "read" else ""}><span>{t(title)}<small>{t(hint)}</small></span></label>'
                      for key, title, hint in options)
            + '</div></fieldset>')


def _duration(t, admin):
    return (f'<fieldset><legend>{t("Geldigheid")}</legend>'
            f'<label for="ttl">{t("Geldigheid in uren")}</label>'
            f'<input id="ttl" name="ttl_hours" type="number" inputmode="numeric" value="{1 if admin else 24}" '
            'min="1" max="720" step="1" aria-describedby="ttl-hint">'
            f'<p class="hint" id="ttl-hint">{t("1 tot 720 uur (30 dagen). Korter is veiliger.")}</p>'
            '<label class="choice"><input type="checkbox" name="no_expiry" value="yes">'
            f'<span>{t("Geen vervaldatum")}<small>{t("Vink dit alleen aan voor een vaste koppeling. Het aantal uren telt dan niet. Trek het token in zodra het niet meer nodig is.")}</small></span></label>'
            '</fieldset>')


def _needs_folder(t):
    return (f'<section class="ds-card empty-state"><p>{t("Maak eerst een map in de kluis.")}</p>'
            + _actions(_link("vault", t("Naar de kluis"), primary=True)) + '</section>')


def _token_form(view, csrf, folders, selected, t):
    admin = view == "admin-new"
    all_folders = view == "all"
    if not folders and not (admin or all_folders):
        return _needs_folder(t)
    action = "/admin-tokens" if admin else "/tokens"
    form = f'<form method="post" action="{action}" autocomplete="off">' + _hidden("csrf", csrf) + _label_field(t)
    if not admin:
        form += _hidden("scope", "all" if all_folders else "selected")
        if not all_folders:
            choices = "".join(
                f'<label class="choice"><input type="checkbox" name="folders" value="{_escape(f)}"'
                f'{" checked" if f == selected else ""}><span>{_escape(f)}</span></label>' for f in folders)
            form += (f'<fieldset><legend>{t("Tot welke mappen?")}</legend><div class="choices">{choices}</div>'
                     f'<p class="hint">{t("Toegang geldt ook voor submappen.")}</p></fieldset>')
        form += _access_choices(t)
    form += _duration(t, admin)
    if admin or all_folders:
        key = "confirm_admin" if admin else "confirm_all"
        risk = ADMIN_RISK if admin else "Geef alleen toegang tot alle mappen als dit echt nodig is."
        confirm = ("Ik geef dit token het recht om andere tokens te beheren." if admin
                   else "Ik geef ook toegang tot mappen die later worden gemaakt.")
        form += (f'<p class="notice warn">{t(risk)}</p>'
                 f'<label class="choice confirm"><input type="checkbox" name="{key}" value="yes" required>'
                 f'<span>{t(confirm)}</span></label>')
    label = "Beheerderstoken maken" if admin else "Toegangstoken maken"
    return f'<section class="ds-card">{form}<button class="primary" type="submit">{t(label)}</button></form></section>'


def _policy_form(csrf, folders, t):
    if not folders:
        return _needs_folder(t)
    rows = []
    for i, folder in enumerate(folders):
        opts = "".join(f'<option value="{_escape(key + ":" + folder)}">{t(RIGHTS[key])}</option>'
                       for key in ("read", "write", "read_write", "none"))
        rows.append(f'<div class="perm-row"><label for="perm-{i}">{_escape(folder)}</label>'
                    f'<select id="perm-{i}" name="permissions"><option value="inherit">{t("Volg standaard")}</option>'
                    f'{opts}</select></div>')
    return ('<section class="ds-card"><form method="post" action="/policy-tokens" autocomplete="off">'
            + _hidden("csrf", csrf) + _label_field(t)
            + f'<fieldset><legend>{t("Rechten per map")}</legend>'
            f'<p class="hint">{t("Een eigen instelling gaat vóór de standaard en geldt ook voor submappen; de meest specifieke map wint.")}</p>'
            + "".join(rows) + '</fieldset>'
            + f'<fieldset><legend>{t("Standaard voor andere mappen")}</legend>'
            f'<label for="default-access">{t("Recht op mappen zonder eigen instelling")}</label>'
            '<select id="default-access" name="default_access">'
            f'<option value="none">{t("Geen toegang")}</option><option value="read">{t("Lezen")}</option></select>'
            '<label class="choice confirm"><input type="checkbox" name="confirm_all" value="yes">'
            f'<span>{t("Bij standaard Lezen geef ik ook leestoegang tot toekomstige mappen.")}</span></label></fieldset>'
            + _duration(t, False)
            + f'<button class="primary" type="submit">{t("Toegangstoken maken")}</button></form></section>')


def _settings(csrf, lang, theme, t):
    options = "".join(f'<option value="{key}"{" selected" if theme == key else ""}>{t(title)}</option>'
                      for key, title in (("system", "Volg apparaat"), ("light", "Licht"), ("dark", "Donker")))
    return (f'<section class="ds-card" aria-labelledby="look-heading"><h2 id="look-heading">{t("Weergave")}</h2>'
            '<form method="post" action="/appearance">' + _hidden("csrf", csrf)
            + f'<label for="lang">{t("Taal")}</label><select id="lang" name="lang">'
            + f'<option value="nl" lang="nl"{" selected" if lang == "nl" else ""}>Nederlands</option>'
            + f'<option value="en" lang="en"{" selected" if lang == "en" else ""}>English</option></select>'
            + f'<label for="theme">{t("Thema")}</label><select id="theme" name="theme">{options}</select>'
            + f'<button type="submit" class="primary">{t("Opslaan")}</button></form></section>'
            + f'<section class="ds-card" aria-labelledby="admin-heading"><h2 id="admin-heading">{t("Beheer")}</h2>'
            + f'<p>{t("Met dit token kun je via de API gewone tokens maken, bekijken en intrekken.")}</p>'
            + f'<p class="hint">{t(ADMIN_RISK)}</p>'
            + _actions(_link("admins", t("Beheerderstokens"))) + '</section>'
            + f'<section class="ds-card" aria-labelledby="session-heading"><h2 id="session-heading">{t("Sessie")}</h2>'
            + '<form method="post" action="/logout">' + _hidden("csrf", csrf)
            + f'<button type="submit" class="secondary">{t("Uitloggen")}</button></form></section>')


def render(csrf, folders, selected, names, tokens, notice="", issued=None, lang="nl",
           admin_tokens=(), view="vault", theme="system", editor=None, error=False, search=None):
    lang = lang if lang in ("nl", "en") else "en"
    view = view if view in VIEWS else "vault"

    def tr(key):
        return EN[key] if lang == "en" else key

    def t(key, **params):
        return _escape(tr(key).format(**params))

    if editor is not None:
        view = "edit"
    section = SECTION[view]
    parent = PARENT.get(view)
    folder_ok = selected in folders

    nav = "".join(
        f'<a href="{route(key)}"'
        + (' aria-current="page"' if key == view else ' aria-current="location"' if key == section else '')
        + f'>{t(label)}</a>' for key, label in DESTINATIONS)
    header = (f'<a class="ds-skip" href="#main">{t("Naar inhoud")}</a><header class="ds-top">'
              '<a class="ds-brand" href="/"><img src="/icon.png" alt="" width="24" height="24">Secrets Service</a>'
              f'<nav class="ds-destinations" aria-label="{t("Hoofdnavigatie")}">{nav}</nav></header>')

    back = ""
    if parent:
        back_folder = selected if parent == "vault" and folder_ok else ""
        back_name = selected if back_folder else tr(TITLES[parent])
        back = (f'<p class="back"><a href="{_escape(route(parent, back_folder))}">'
                f'{t("Terug naar {name}", name=back_name)}</a></p>')
    if view == "vault" and folder_ok:
        caption, title = t("Map"), _escape(selected)
    elif view in ("add", "edit") and folder_ok:
        caption, title = t("Map") + ": " + _escape(selected), t(TITLES[view])
    else:
        caption, title = "", t(TITLES[view])
    intro = INTROS.get(view)
    heading = (back + '<div class="page-head"><div class="page-title">'
               + (f'<p class="caption">{caption}</p>' if caption else "")
               + f'<h1>{title}</h1>' + (f'<p class="sub">{t(intro)}</p>' if intro else "") + '</div>'
               + (_picker(folders, selected, t) if view == "vault" else "") + '</div>')

    if view == "vault":
        body = (_search_form(t) if folders else "") + _vault(csrf, folders, selected, names, t)
    elif view == "search":
        body = _search(csrf, search or ("", [], [], False), t)
    elif view in ("edit", "add"):
        body = (_secret_form(csrf, selected, t, editor) if folder_ok else
                f'<p class="notice error" role="alert">{t("Map niet beschikbaar.")}</p>'
                + _actions(_link("vault", t("Naar de kluis"))))
    elif view == "agents":
        body = (_actions(_link("new", t("Agenttoken maken"), primary=True))
                + f'<section class="ds-card" aria-labelledby="tokens-heading"><h2 id="tokens-heading">{t("Uitgegeven tokens")}</h2>'
                + _records(csrf, tokens, t, lang) + '</section>'
                + f'<details class="ds-card ds-collapsible"><summary>{t("Geavanceerd: toegang tot alle mappen")}</summary>'
                + f'<p>{t("Geef alleen toegang tot alle mappen als dit echt nodig is.")}</p>'
                + _actions(_link("all", t("Token voor alle mappen maken"))) + '</details>')
    elif view == "admins":
        body = (f'<p class="notice warn">{t(ADMIN_RISK)}</p>'
                + _actions(_link("admin-new", t("Beheerderstoken maken"), primary=True))
                + f'<section class="ds-card" aria-labelledby="tokens-heading"><h2 id="tokens-heading">{t("Uitgegeven tokens")}</h2>'
                + _records(csrf, admin_tokens, t, lang, admin=True) + '</section>')
    elif view == "policy":
        body = _policy_form(csrf, folders, t)
    elif view == "settings":
        body = _settings(csrf, lang, theme, t)
    else:
        body = _token_form(view, csrf, folders, selected, t)
    if view in ("new", "policy"):
        tabs = "".join(
            f'<a href="{_escape(route(mode, selected))}"'
            + (' aria-current="page"' if mode == view else "")
            + f'>{t(label)}</a>' for mode, label in (("new", "Gelijke rechten"), ("policy", "Rechten per map")))
        body = f'<nav class="ds-tabs" aria-label="{t("Toegangsrechten")}">{tabs}</nav>' + body

    if issued:
        notice = ""  # The one-time result already confirms issuance.
    status = (f'<p class="notice {"error" if error else "success"}" role="{"alert" if error else "status"}">'
              f'{_escape(notice)}</p>' if notice else "")
    theme_attr = f' data-theme="{theme}"' if theme in ("light", "dark") else ""
    page_title = (_escape(selected) + " · " if view == "vault" and folder_ok else "") + t(TITLES[view])
    return (f'<!doctype html><html lang="{lang}"{theme_attr}><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'
            '<meta name="format-detection" content="telephone=no">'
            f'<title>{page_title} · Secrets Service</title><link rel="icon" href="/icon.png" type="image/png">'
            '<link rel="stylesheet" href="/style/tokens.css"><link rel="stylesheet" href="/style/base.css">'
            '<link rel="stylesheet" href="/style/workspace.css"></head><body class="ds-workspace">'
            + header + f'<main class="ds-main vault{" task" if view in TASKS else ""}" id="main" tabindex="-1">'
            + heading + status + _issued(issued, t, view) + body
            + ('<script src="/static/clear-private.js" defer></script>' if issued or view in ("add", "edit") else "")
            + '</main></body></html>')
