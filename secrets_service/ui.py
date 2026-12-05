"""Private, server-rendered human interface. No client-side token storage."""
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

from .ui_strings import EN


VIEWS = ("vault", "add", "agents", "new", "all", "policy", "admins", "admin-new", "settings")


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


def _issued(issued, t, view):
    if not issued:
        return ""
    token_id, raw = issued
    return ('<section class="ds-card notice issued" aria-labelledby="issued-heading">'
            f'<h2 id="issued-heading">{t("Nieuw toegangstoken")}</h2>'
            f'<p>{t("Kopieer dit token voordat je de pagina sluit.")}</p>'
            f'<code id="issued-value" aria-label="{t("Eenmalig getoond toegangstoken")}">{_escape(raw)}</code>'
            '<div class="copy-row">'
            f'<button type="button" class="secondary" id="copy-issued" hidden data-ok="{t("Gekopieerd.")}" '
            f'data-fail="{t("Kopiëren is niet gelukt. Selecteer de waarde handmatig.")}">{t("Kopieer token")}</button>'
            '<span id="copy-status" role="status"></span></div><script src="/static/copy-issued.js" defer></script>'
            f'<p class="meta">{t("Token-ID")}: {_escape(token_id)}</p>'
            + _link(view, t("Gereed")) + '</section>')


def route(view="vault", folder=""):
    values = {}
    if view != "vault":
        values["view"] = view
    if folder:
        values["folder"] = folder
    return "/?" + urlencode(values) if values else "/"


def _link(view, label, folder="", primary=False):
    return f'<a class="action {"primary" if primary else "secondary"}" href="{_escape(route(view,folder))}">{label}</a>'


def _vault(csrf, folders, selected, names, t):
    creation = (
        '<form method="post" action="/folders" autocomplete="off">' + _hidden("csrf", csrf)
        + f'<label for="new-folder">{t("Naam van de map")}</label>'
        '<input id="new-folder" name="name" maxlength="128" required>'
        + f'<button class="primary">{t("Map maken")}</button></form>')
    if not folders:
        return (f'<section class="ds-card card ds-task"><h2>{t("Nieuwe map")}</h2>'
                f'<p class="muted">{t("Er zijn nog geen mappen.")}</p>{creation}</section>')
    links = "".join(
        f'<li><a href="{_escape(route("vault", folder))}"'
        + (' aria-current="true"' if folder == selected else '')
        + f'>{_escape(folder)}</a></li>' for folder in folders)
    chooser = (f'<details class="ds-card card inline"><summary>{t("Andere map")}</summary>'
               f'<ul class="folder-list">{links}</ul><details class="inline"><summary>{t("Nieuwe map")}</summary>'
               f'{creation}</details></details>')
    if selected not in folders:
        return f'<p role="alert">{t("Map niet beschikbaar.")}</p>' + chooser
    rows = []
    for name in names:
        rows.append(f'<li class="record"><strong>{_escape(name)}</strong>'
                    '<form method="post" action="/secrets/reveal">' + _hidden("csrf", csrf)
                    + _hidden("folder", selected) + _hidden("name", name)
                    + f'<button aria-label="{t("{name} tonen en bewerken", name=name)}">'
                      f'{t("Tonen en bewerken")}</button></form></li>')
    listing = ('<ul class="records">' + "".join(rows) + '</ul>' if rows else
               f'<p class="muted">{t("In deze map is nog niets opgeslagen.")}</p>')
    return (chooser + f'<section class="ds-card card"><h2>{t("Geheimen")} ({len(rows)})</h2>'
            + listing + '</section>')


def _secret_form(csrf, folder, t, editor=None):
    editing = editor is not None
    if editing:
        name, value, binding, encoded = editor
        fields = (_hidden("name", name) + _hidden("binding", binding)
                  + f'<h2>{_escape(name)}</h2>')
        if encoded:
            fields += f'<p>{t("Deze waarde bevat speciale tekens. Bewerk de tekst als JSON-string.")}</p>'
    else:
        value = ""
        fields = (_hidden("mode", "create") + f'<label for="name">{t("Naam")}</label>'
                  '<input id="name" name="name" maxlength="128" required>')
    path = "/secrets/update" if editing else "/secrets"
    required = "" if editing else " required"
    return (f'<section class="ds-card card flow ds-task"><form method="post" action="{path}" autocomplete="off">'
            + _hidden("csrf", csrf) + _hidden("folder", folder) + fields
            + f'<label for="secret-value">{t("Geheime waarde")}</label>'
            + f'<textarea id="secret-value" name="value" autocomplete="off" autocapitalize="off" '
              f'spellcheck="false"{required}>\n{_escape(value)}</textarea>'
            + f'<div class="actions"><button class="primary">{t("Geheim opslaan")}</button>'
            + _link("vault", t("Annuleren"), folder) + '</div></form></section>')


def _records(csrf, tokens, t, lang, admin=False):
    from time import time
    rows = []
    for token in tokens:
        revoked = bool(token.get("revoked"))
        expiry = token.get("expires_at",token.get("expires"))
        expired = isinstance(expiry,(int,float)) and expiry <= time()
        label = token.get("label") or token["id"]
        badge = t("Ingetrokken") if revoked else t("Verlopen") if expired else t("Actief")
        timing = t("Geen vervaldatum") if token.get("never_expires") is True else t("Geldig tot") + ": " + _expiry(expiry,t,lang)
        meta = f'<span>{t("Token-ID")}: <code>{_escape(token["id"])}</code></span><span>{timing}</span>'
        if not admin:
            rights = {"read":"Lezen","write":"Schrijven","read_write":"Lezen en schrijven","none":"Geen toegang"}
            rules=token.get("permissions")
            if rules:
                default=t(rights.get(token.get("default_access"),"Geen toegang"))
                meta += f'<span>{t("Standaard voor andere mappen")}: {default}</span>'
                meta += "".join(f'<span>{_escape(folder)}: {t(rights[access])}</span>' for folder,access in rules.items())
            else:
                token_folders = token.get("folders") or [token.get("folder","")]
                scope = t("Alle mappen, ook toekomstige") if token.get("all_folders") else ", ".join(_escape(x) for x in token_folders)
                meta += f'<span>{t("Recht")}: {t(rights.get(token.get("access"),"Onbekend"))}</span><span>{t("Bereik")}: {scope}</span>'
        revoke_notice = ("Ook bijbehorende agenttokens die sinds de upgrade zijn uitgegeven worden ingetrokken."
                         if admin else "Dit stopt toegang via dit token direct.")
        action = "" if revoked or expired else (
            f'<details class="inline"><summary>{t("Token {label} intrekken",label=label)}</summary><form method="post" action="{"/admin-revoke" if admin else "/revoke"}">'
            + _hidden("csrf",csrf) + _hidden("id",token["id"])
            + f'<p class="meta">{t(revoke_notice)}</p>'
            f'<button class="danger" type="submit" aria-label="{t("Token {label} intrekken",label=label)}">{t("Bevestig intrekken")}</button></form></details>')
        rows.append(f'<li><details><summary><strong>{_escape(label)}</strong> '
                    f'<span class="pill">{badge}</span></summary><div class="meta record-meta">{meta}</div>'
                    f'{action}</details></li>')
    return ('<ul class="records">' + "".join(rows) + '</ul>' if rows else
            f'<p class="muted">{t("Er zijn nog geen tokens van dit type.")}</p>')


def _duration(t, admin):
    return (f'<fieldset><legend>{t("Geldigheid")}</legend>'
            f'<label for="ttl">{t("Geldigheid in uren")}</label>'
            f'<input id="ttl" name="ttl_hours" type="number" value="{1 if admin else 24}" min="1" max="720" step="1">'
            '<label class="choice"><input type="checkbox" name="no_expiry" value="yes">'
            f'<span>{t("Geen vervaldatum")}</span></label>'
            f'<p class="meta">{t("Met Geen vervaldatum wordt het aantal uren genegeerd.")}</p></fieldset>')


def _token_form(view, csrf, folders, selected, t):
    admin=view=="admin-new"
    all_folders=view=="all"
    if not folders and not (admin or all_folders):
        return f'<section class="ds-card card flow ds-task"><p>{t("Maak eerst een map in de kluis.")}</p>{_link("vault",t("Naar de kluis"))}</section>'
    action="/admin-tokens" if admin else "/tokens"
    base = f'<form method="post" action="{action}" autocomplete="off">' + _hidden("csrf",csrf)
    base += f'<label for="label">{t("Label voor de agent of app")}</label><input id="label" name="label" maxlength="128" required>'
    if not admin:
        base += _hidden("scope","all" if all_folders else "selected")
        if not all_folders:
            choices = "".join(
                f'<label class="choice"><input type="checkbox" name="folders" value="{_escape(f)}"'
                f'{" checked" if f==selected else ""}><span>{_escape(f)}</span></label>' for f in folders)
            base += f'<fieldset><legend>{t("Kies specifieke mappen")}</legend>{choices}<p class="meta">{t("Toegang erft niet naar submappen.")}</p></fieldset>'
        base += (f'<label for="access">{t("Wat mag dit token doen?")}</label><select id="access" name="access">'
                 f'<option value="read">{t("Lezen")}</option><option value="write">{t("Schrijven")}</option>'
                 f'<option value="read_write">{t("Lezen en schrijven")}</option></select>')
    base += _duration(t,admin)
    if admin or all_folders:
        key = "confirm_admin" if admin else "confirm_all"
        if admin:
            base += f'<p class="risk">{t("Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer.")}</p>'
        label = "Ik geef dit token het recht om andere tokens te beheren." if admin else "Ik geef ook toegang tot mappen die later worden gemaakt."
        base += f'<label class="choice"><input type="checkbox" name="{key}" value="yes" required><span>{t(label)}</span></label>'
    return '<section class="ds-card card flow ds-task">' + base + (
        f'<button class="primary" type="submit">{t("Beheerderstoken maken" if admin else "Toegangstoken maken")}</button></form></section>')


def _policy_form(csrf, folders, t):
    if not folders:
        return f'<section class="ds-card card flow ds-task"><p>{t("Maak eerst een map in de kluis.")}</p>{_link("vault",t("Naar de kluis"))}</section>'
    choices=[]
    for i, folder in enumerate(folders):
        opts="".join(f'<option value="{_escape(key+":"+folder)}">{t(title)}</option>'
                     for key,title in (("read","Lezen"),("write","Schrijven"),
                                       ("read_write","Lezen en schrijven"),("none","Geen toegang")))
        choices.append(f'<label for="perm-{i}">{_escape(folder)}</label><select id="perm-{i}" name="permissions">'
                       f'<option value="inherit">{t("Volg standaard")}</option>{opts}</select>')
    return ('<section class="ds-card card flow ds-task"><form method="post" action="/policy-tokens" autocomplete="off">'
            + _hidden("csrf",csrf) + f'<label for="label">{t("Label voor de agent of app")}</label>'
            '<input id="label" name="label" maxlength="128" required>'
            f'<fieldset><legend>{t("Standaard voor andere mappen")}</legend>'
            f'<label for="default-access">{t("Recht op mappen zonder eigen instelling")}</label>'
            '<select id="default-access" name="default_access">'
            f'<option value="none">{t("Geen toegang")}</option><option value="read">{t("Lezen")}</option></select>'
            '<label class="choice"><input type="checkbox" name="confirm_all" value="yes">'
            f'<span>{t("Bij standaard Lezen geef ik ook leestoegang tot toekomstige mappen.")}</span></label></fieldset>'
            f'<fieldset><legend>{t("Rechten per map")}</legend>'
            f'<p class="meta">{t("Een eigen instelling gaat vóór de standaard. Toegang erft niet naar submappen.")}</p>'
            + "".join(choices) + '</fieldset>' + _duration(t,False)
            + f'<button class="primary" type="submit">{t("Toegangstoken maken")}</button></form></section>')


def _settings(csrf, lang, theme, t):
    options="".join(f'<option value="{key}"{" selected" if theme==key else ""}>{t(title)}</option>'
                    for key,title in (("system","Volg apparaat"),("light","Licht"),("dark","Donker")))
    return (f'<section class="ds-card card flow ds-task"><h2>{t("Weergave")}</h2><form method="post" action="/appearance">'
            + _hidden("csrf",csrf)
            + f'<label for="lang">{t("Taal")}</label><select id="lang" name="lang">'
            + f'<option value="nl" lang="nl"{" selected" if lang=="nl" else ""}>Nederlands</option>'
            + f'<option value="en" lang="en"{" selected" if lang=="en" else ""}>English</option></select>'
            + f'<label for="theme">{t("Thema")}</label><select id="theme" name="theme">{options}</select>'
            + f'<button type="submit" class="primary">{t("Opslaan")}</button></form></section>'
            + f'<section class="ds-card card flow ds-task"><h2>{t("Sessie")}</h2><form method="post" action="/logout">'
            + _hidden("csrf",csrf)
            + f'<button type="submit" class="secondary">{t("Uitloggen")}</button></form></section>')


def render(csrf, folders, selected, names, tokens, notice="", issued=None, lang="nl",
           admin_tokens=(), view="vault", theme="system", editor=None, error=False):
    lang = lang if lang in ("nl","en") else "en"
    view = view if view in VIEWS else "vault"
    def t(key, **params):
        return _escape((EN[key] if lang=="en" else key).format(**params))

    if editor is not None:
        view = "edit"
    parent={"add":"vault","edit":"vault","new":"agents","all":"agents","policy":"agents","admin-new":"admins"}.get(view,view)
    labels={"vault":"Kluis","agents":"Agenttokens","admins":"Beheerderstokens","settings":"Instellingen",
            "new":"Agenttoken maken","all":"Token voor alle mappen maken","policy":"Rechten per map","admin-new":"Beheerderstoken maken"}
    labels.update(add="Geheim toevoegen", edit="Geheim bewerken")
    nav_labels = {"vault":"Kluis", "agents":"Tokens", "admins":"Beheer", "settings":"Instellingen"}
    nav = "".join(
        f'<a href="{route(section)}"'
        + (' aria-current="page"' if section == view else ' aria-current="location"' if section == parent else '')
        + f'>{t(label)}</a>' for section, label in nav_labels.items())
    action = ""
    if view == "vault" and selected in folders:
        action = _link("add", t("Geheim toevoegen"), selected, primary=True)
    elif view == "agents":
        action = _link("new", t("Agenttoken maken"), primary=True)
    elif view == "admins":
        action = _link("admin-new", t("Beheerderstoken maken"), primary=True)
    header = (f'<a class="ds-skip" href="#main">{t("Naar inhoud")}</a><header class="ds-top">'
              '<a class="ds-brand" href="/"><img src="/icon.png" alt="" width="24" height="24">Secrets Service</a>'
              f'<nav class="ds-destinations" aria-label="{t("Hoofdnavigatie")}">{nav}</nav>{action}</header>')
    back_folder = selected if parent == "vault" else ""
    back = (f'<p><a href="{_escape(route(parent, back_folder))}">{t("Terug naar overzicht")}</a></p>'
            if parent != view else "")
    title = _escape(selected) if view == "vault" and selected in folders else t(labels[view])
    context = (t("Geselecteerde map") if view == "vault" and selected in folders else
               _escape(selected) if view in ("edit", "add") else "")
    heading = (f'{back}<div class="heading">' + (f'<p class="meta">{context}</p>' if context else "")
               + f'<h1>{title}</h1></div>')
    if view=="vault":
        body=_vault(csrf,folders,selected,names,t)
    elif view in ("edit", "add"):
        body = (_secret_form(csrf, selected, t, editor) if selected in folders else
                f'<p role="alert">{t("Map niet beschikbaar.")}</p>' + _link("vault",t("Naar de kluis")))
    elif view in ("agents","admins"):
        admin=view=="admins"
        info=(f'<section class="ds-card card risk"><p>{t("Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer.")}</p></section>'
              if admin else "")
        body=(info + f'<section class="ds-card card"><h2>{t("Uitgegeven tokens")}</h2>'
              + _records(csrf,admin_tokens if admin else tokens,t,lang,admin) + '</section>')
        if not admin:
            body = ('<div class="actions">' + _link("policy", t("Rechten per map instellen"))
                    + '</div>' + body + f'<details class="ds-card card inline"><summary>{t("Geavanceerd")}</summary>'
                    + _link("all", t("Token voor alle mappen maken")) + '</details>')
    elif view=="policy":
        body=_policy_form(csrf,folders,t)
    elif view=="settings":
        body=_settings(csrf,lang,theme,t)
    else:
        body=_token_form(view,csrf,folders,selected,t)
    if view in ("new","policy"):
        tabs = "".join(
            f'<a href="{_escape(route(mode, selected))}"'
            + (' aria-current="page"' if mode == view else "")
            + f'>{t(label)}</a>' for mode, label in (("new","Gelijke rechten"),("policy","Rechten per map")))
        body = f'<nav class="ds-tabs" aria-label="{t("Toegangsrechten")}">{tabs}</nav>' + body
    if issued:
        notice = ""  # The one-time result already confirms issuance.
    status = (f'<p class="ds-card notice{" error" if error else ""}" role="{"alert" if error else "status"}">{_escape(notice)}</p>' if notice else "")
    theme_attr=f' data-theme="{theme}"' if theme in ("light","dark") else ""
    return (f'<!doctype html><html lang="{lang}"{theme_attr}><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{t(labels[view])} · Secrets Service</title><link rel="icon" href="/icon.png" type="image/png">'
            '<link rel="stylesheet" href="/style/tokens.css"><link rel="stylesheet" href="/style/base.css">'
            '<link rel="stylesheet" href="/style/workspace.css"></head><body class="ds-workspace">'
            + header + '<main class="ds-main vault" id="main" tabindex="-1">'
            + heading + status + _issued(issued,t,view) + body
            + ('<script src="/static/clear-private.js" defer></script>' if issued or view in ("add","edit") else "")
            + '</main></body></html>')
