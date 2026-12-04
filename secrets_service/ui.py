"""Private, server-rendered human interface. No client-side token storage."""
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

from .ui_strings import EN


STYLE = """
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:var(--page);font:var(--type-body)/var(--leading-body) var(--font-body)}
.ds-brand img{border-radius:8px;flex:none}.ds-nav .ds-nav-section{justify-content:center}
.vault{max-width:70rem}.vault h1{font-size:clamp(1.7rem,5vw,2.4rem);line-height:1.16;margin:.35rem 0}
.vault h2{margin:0 0 .45rem;font-size:1.15rem}.vault p{margin:.35rem 0 .8rem}
.muted,.meta{color:var(--secondary)}.meta{font-size:.875rem;overflow-wrap:anywhere}
.heading{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;margin:6px 0 20px}
.kicker{font-size:.8rem;font-weight:650;letter-spacing:.07em;color:var(--action);text-transform:uppercase}
.card,.notice{padding:clamp(16px,3vw,26px);margin-bottom:16px;min-width:0}
.flow{max-width:44rem}.vault-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,24rem),1fr));gap:16px;align-items:start}
[hidden]{display:none!important}form{display:grid;gap:12px}label,legend{font-weight:650}
input:not([type=hidden]),textarea,select,button,.action{min-height:44px;font:inherit;border:1px solid var(--line);border-radius:8px;padding:.55rem .75rem}
input:not([type=hidden]),textarea,select{width:100%;min-width:0;background:var(--page);color:var(--ink);font-size:max(16px,1rem)}
button,.action{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;width:fit-content;font-weight:650;text-align:center;text-decoration:none}
button.primary,.action.primary{background:var(--action);color:var(--on-action);border-color:var(--action)}
button.secondary,.action.secondary{color:var(--ink);background:var(--page)}button.danger{color:var(--error);background:var(--surface);border-color:var(--error)}
:focus-visible{outline:2px solid var(--focus);outline-offset:3px}
textarea{resize:vertical;min-height:6rem;-webkit-text-security:disc}
fieldset{min-width:0;border:1px solid var(--line);border-radius:8px;padding:12px;margin:0}
.choice{display:flex;align-items:center;gap:10px;min-height:44px;overflow-wrap:anywhere;cursor:pointer}
.choice input[type=checkbox]{width:1.2rem;height:1.2rem;min-height:0;flex:none;margin:0;accent-color:var(--action)}
ul.records{list-style:none;padding:0;margin:0}.records li{border-top:1px solid var(--line);padding:12px 0;overflow-wrap:anywhere}
.records li:last-child{padding-bottom:0}.record{display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:10px}
.record-content{flex:1;min-width:min(100%,14rem)}.record-title{font-size:1.04rem}.record-meta{display:grid;gap:3px}
.pill{display:inline-block;font-size:.81rem;padding:3px 8px;border-radius:20px;background:var(--wash);color:var(--ink);font-weight:650}
details.inline>summary{cursor:pointer;min-height:44px;padding:.6rem 0;font-weight:650;color:var(--action)}
details.inline>form{padding-bottom:8px}
.notice{border-color:var(--action)}.issued,.risk{border-color:var(--warning);background:var(--warning-bg);color:var(--warning)}
.copy-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}
.issued code{display:block;color:var(--ink);padding:.7rem;background:var(--page);border:1px solid var(--line);border-radius:8px;overflow-wrap:anywhere;user-select:all;white-space:pre-wrap}
.footer{margin-top:24px;color:var(--secondary);font-size:.85rem}
@media(max-width:600px){.ds-top .ds-nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:2px}.ds-nav .ds-nav-section{white-space:normal}.heading .primary,.flow form button.primary{width:100%}}
"""
VIEWS = ("vault","agents","new","all","policy","admins","admin-new","settings")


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


def _issued(issued, t):
    if not issued:
        return ""
    token_id, raw = issued
    return ('<section class="notice issued" aria-labelledby="issued-heading">'
            f'<h2 id="issued-heading">{t("Nieuw toegangstoken")}</h2>'
            f'<p>{t("Kopieer het nu. Na het verlaten van deze pagina kun je het niet terugzien. ")}'
            f'{t("Geef het alleen aan de bedoelde app of AI-agent en deel het niet in gewone chat.")}</p>'
            f'<code id="issued-value" aria-label="{t("Eenmalig getoond toegangstoken")}">{_escape(raw)}</code>'
            '<div class="copy-row">'
            f'<button type="button" class="secondary" id="copy-issued" hidden data-ok="{t("Gekopieerd.")}" '
            f'data-fail="{t("Kopiëren is niet gelukt. Selecteer de waarde handmatig.")}">{t("Kopieer token")}</button>'
            '<span id="copy-status" role="status"></span></div><script src="/static/copy-issued.js" defer></script>'
            f'<p class="meta">{t("Token-ID")}: {_escape(token_id)}</p></section>')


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
        '<details class="inline"><summary>' + t("Nieuwe map") + '</summary>'
        '<form method="post" action="/folders" autocomplete="off">' + _hidden("csrf",csrf)
        + f'<label for="new-folder">{t("Naam van de map")}</label>'
        '<input id="new-folder" name="name" maxlength="128" required>'
        + f'<button class="primary" type="submit">{t("Map maken")}</button></form></details>')
    options = "".join(f'<option value="{_escape(x)}"{" selected" if x==selected else ""}>{_escape(x)}</option>' for x in folders)
    selector = (f'<form method="get" action="/"><label for="folder-choice">{t("Map openen")}</label>'
                f'<select id="folder-choice" name="folder">{options}</select>'
                f'<button class="secondary" type="submit">{t("Openen")}</button></form>' if options
                else f'<p class="muted">{t("Er zijn nog geen mappen.")}</p>')
    folder_card = f'<section class="ds-card card"><h2>{t("Mappen")}</h2>{selector}{creation}</section>'
    if not selected or selected not in folders:
        return '<div class="vault-grid">' + folder_card + (
            f'<section class="ds-card card"><h2>{t("Aan de slag")}</h2>'
            f'<p>{t("Maak eerst een map. Daarna kun je een geheim opslaan of een agent toegang geven.")}</p></section></div>')
    listing = ('<ul class="records">' + "".join(f'<li>{_escape(x)}</li>' for x in names) + '</ul>'
               if names else f'<p class="muted">{t("In deze map is nog niets opgeslagen.")}</p>')
    return '<div class="vault-grid">' + folder_card + (
        f'<section class="ds-card card"><h2>{_escape(selected)}</h2>'
        f'<p class="muted">{t("Hier staan alleen de namen. Waarden worden niet teruggegeven aan deze beheerpagina.")}</p>'
        + listing +
        f'<details class="inline"><summary>{t("Geheim toevoegen of vervangen")}</summary>'
        '<form method="post" action="/secrets" autocomplete="off">'
        + _hidden("csrf",csrf) + _hidden("folder",selected)
        + f'<label for="secret-name">{t("Naam")}</label><input id="secret-name" name="name" maxlength="128" required>'
        + f'<label for="secret-value">{t("Geheime waarde")}</label>'
        '<textarea name="value" id="secret-value" autocomplete="off" spellcheck="false" autocapitalize="off" rows="3" required></textarea>'
        + f'<p class="meta">{t("Een bestaande naam in deze map wordt vervangen.")}</p>'
        + f'<button class="primary" type="submit">{t("Geheim opslaan")}</button></form></details></section></div>')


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
        meta = f'<span>{timing}</span>'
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
        action = "" if revoked or expired else (
            f'<details class="inline"><summary>{t("Intrekken")}</summary><form method="post" action="{"/admin-revoke" if admin else "/revoke"}">'
            + _hidden("csrf",csrf) + _hidden("id",token["id"])
            + f'<p class="meta">{t("Dit stopt toegang via dit token direct.")}</p>'
            f'<button class="danger" type="submit" aria-label="{t("Token {label} intrekken",label=label)}">{t("Bevestig intrekken")}</button></form></details>')
        rows.append(f'<li><div class="record"><div class="record-content"><strong class="record-title">{_escape(label)}</strong> '
                    f'<span class="pill">{badge}</span><div class="meta record-meta">{meta}</div></div>{action}</div></li>')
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
        return f'<section class="ds-card card flow"><p>{t("Maak eerst een map in de kluis.")}</p>{_link("vault",t("Naar de kluis"))}</section>'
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
        label = "Ik geef dit token het recht om andere tokens te beheren." if admin else "Ik geef ook toegang tot mappen die later worden gemaakt."
        base += f'<label class="choice"><input type="checkbox" name="{key}" value="yes" required><span>{t(label)}</span></label>'
    return '<section class="ds-card card flow">' + base + (
        f'<button class="primary" type="submit">{t("Beheerderstoken maken" if admin else "Toegangstoken maken")}</button></form></section>')


def _policy_form(csrf, folders, t):
    if not folders:
        return f'<section class="ds-card card flow"><p>{t("Maak eerst een map in de kluis.")}</p>{_link("vault",t("Naar de kluis"))}</section>'
    choices=[]
    for i, folder in enumerate(folders):
        opts="".join(f'<option value="{_escape(key+":"+folder)}">{t(title)}</option>'
                     for key,title in (("read","Lezen"),("write","Schrijven"),
                                       ("read_write","Lezen en schrijven"),("none","Geen toegang")))
        choices.append(f'<label for="perm-{i}">{_escape(folder)}</label><select id="perm-{i}" name="permissions">'
                       f'<option value="inherit">{t("Volg standaard")}</option>{opts}</select>')
    return ('<section class="ds-card card flow"><form method="post" action="/policy-tokens" autocomplete="off">'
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
    return (f'<section class="ds-card card flow"><h2>{t("Weergave")}</h2><form method="post" action="/appearance">'
            + _hidden("csrf",csrf)
            + f'<label for="lang">{t("Taal")}</label><select id="lang" name="lang">'
            + f'<option value="nl" lang="nl"{" selected" if lang=="nl" else ""}>Nederlands</option>'
            + f'<option value="en" lang="en"{" selected" if lang=="en" else ""}>English</option></select>'
            + f'<label for="theme">{t("Thema")}</label><select id="theme" name="theme">{options}</select>'
            + f'<button type="submit" class="primary">{t("Opslaan")}</button></form></section>'
            + f'<section class="ds-card card flow"><h2>{t("Sessie")}</h2><form method="post" action="/logout">'
            + _hidden("csrf",csrf)
            + f'<button type="submit" class="secondary">{t("Uitloggen")}</button></form></section>')


def render(csrf, folders, selected, names, tokens, notice="", issued=None, lang="nl",
           admin_tokens=(), view="vault", theme="system"):
    lang = lang if lang in ("nl","en") else "en"
    view = view if view in VIEWS else "vault"
    def t(key, **params):
        return _escape((EN[key] if lang=="en" else key).format(**params))

    parent={"new":"agents","all":"agents","policy":"agents","admin-new":"admins"}.get(view,view)
    labels={"vault":"Kluis","agents":"Agenttokens","admins":"Beheerderstokens","settings":"Instellingen",
            "new":"Agenttoken maken","all":"Token voor alle mappen maken","policy":"Rechten per map","admin-new":"Beheerderstoken maken"}
    descriptions={
        "vault":"Bewaar je geheimen per map.",
        "agents":"Geef een app of agent toegang tot de mappen die hij nodig heeft.",
        "admins":"Beheer toegang tot de tokenbeheer-API.",
        "settings":"Kies je taal en weergave of log uit.",
        "new":"Geef alleen toegang tot de aangevinkte mappen.",
        "policy":"Kies per map of het token mag lezen, schrijven of allebei.",
        "all":"Dit token geldt voor alle huidige én toekomstige mappen.",
        "admin-new":"Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer.",
    }
    nav = "".join(
        f'<a class="ds-nav-section{" ds-current" if section==parent else ""}" href="{route(section)}"'
        + (' aria-current="page"' if section==view else (' aria-current="location"' if section==parent else ''))
        + f'>{t(labels[section])}</a>' for section in ("vault","agents","admins","settings"))
    header=(f'<a class="ds-skip" href="#main">{t("Naar inhoud")}</a><header class="ds-top">'
            '<a class="ds-brand" href="/"><img src="/icon.png" alt="" width="34" height="34">Secrets Service</a>'
            f'<nav class="ds-nav" aria-label="{t("Hoofdnavigatie")}">{nav}</nav></header>')
    back = (f'<p><a href="{route(parent)}">{t("Terug naar overzicht")}</a></p>' if parent!=view else '')
    action=(_link("new",t("Agenttoken maken"),primary=True) if view=="agents" else
            _link("admin-new",t("Beheerderstoken maken"),primary=True) if view=="admins" else "")
    heading = (f'{back}<div class="heading"><div><p class="kicker">MegaVibe · 0.0.1 BETA</p>'
               f'<h1>{t(labels[view])}</h1><p class="muted">{t(descriptions[view])}</p></div>{action}</div>')
    if view=="vault":
        body=_vault(csrf,folders,selected,names,t)
    elif view in ("agents","admins"):
        admin=view=="admins"
        info=(f'<section class="ds-card card risk"><p>{t("Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer.")}</p></section>'
              if admin else "")
        body=(info + f'<section class="ds-card card"><h2>{t("Uitgegeven tokens")}</h2>'
              + _records(csrf,admin_tokens if admin else tokens,t,lang,admin) + '</section>')
        if not admin:
            body += (f'<section class="ds-card card"><h2>{t("Verschillende rechten per map")}</h2>'
                     f'<p>{t("Gebruik één token met een andere rol per map.")}</p>'
                     + _link("policy",t("Rechten per map instellen")) + '</section>')
            body += (f'<details class="ds-card card inline"><summary>{t("Geavanceerd")}</summary>'
                     f'<p>{t("Geef alleen toegang tot alle mappen als dit echt nodig is.")}</p>'
                     + _link("all",t("Token voor alle mappen maken")) + '</details>')
    elif view=="policy":
        body=_policy_form(csrf,folders,t)
    elif view=="settings":
        body=_settings(csrf,lang,theme,t)
    else:
        body=_token_form(view,csrf,folders,selected,t)
    status = (f'<p class="ds-card notice" role="status">{_escape(notice)}</p>' if notice else "")
    theme_attr=f' data-theme="{theme}"' if theme in ("light","dark") else ""
    return (f'<!doctype html><html lang="{lang}"{theme_attr}><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{t(labels[view])} · Secrets Service</title><link rel="icon" href="/icon.png" type="image/png">'
            '<link rel="stylesheet" href="/style/tokens.css"><link rel="stylesheet" href="/style/base.css">'
            '<style>' + STYLE + '</style></head><body>' + header + '<main class="ds-main vault" id="main" tabindex="-1">'
            + heading + status + _issued(issued,t) + body + '<footer class="footer">Simple AI Secrets Manager · MegaVibe</footer></main></body></html>')
