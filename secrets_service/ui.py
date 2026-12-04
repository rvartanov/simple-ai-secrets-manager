"""Private, server-rendered human interface. No client-side token storage."""
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

from .ui_strings import EN


STYLE = """
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:var(--page);font:var(--type-body)/var(--leading-body) var(--font-body)}
main{width:min(100%,72rem);margin:auto;padding:clamp(.8rem,4vw,2.4rem)}
code{font-family:var(--font-mono)}
h1{font-size:clamp(1.7rem,5vw,3rem);line-height:1.19;margin:.2rem 0}h2{font-size:1.25rem;margin:0 0 .45rem}
p{margin:.35rem 0 .8rem}.muted{color:var(--secondary)}a{color:var(--action)}
.brand{display:flex;align-items:flex-start;gap:.9rem}.brand img{width:3.35rem;height:3.35rem;border-radius:.65rem;flex:none}
.eyebrow{color:var(--action);font-size:.84rem;letter-spacing:.07em;margin:0}
header,.panel,.notice{padding:clamp(.75rem,2vw,1.3rem);border-radius:var(--radius);border:1px solid var(--line);background:var(--surface);margin-bottom:1rem}
.topbar{position:sticky;top:0;z-index:2;background:var(--surface);border-bottom:1px solid var(--subtle)}
.topbar nav{max-width:72rem;margin:auto;padding:.35rem clamp(.8rem,4vw,2.4rem);display:flex;align-items:center;gap:.55rem;flex-wrap:wrap}
.topbar a,.topbar button{display:inline-flex;align-items:center;width:auto;min-height:var(--control,44px);margin:0;padding:0 .55rem}.topbar form{margin-inline-start:auto}.topbar .language{display:flex;align-items:center;gap:.45rem}.topbar .language select{width:auto}.topbar .language + form{margin-inline-start:0}
fieldset{margin:0;padding:.48rem .7rem;border:1px solid var(--line);border-radius:var(--radius-m);min-width:0}legend{font-weight:700}
.choice{display:flex;gap:.55rem;align-items:center;min-height:var(--control,44px);overflow-wrap:anywhere;cursor:pointer}.choice input{margin:0;min-height:auto;width:1.2rem;height:1.2rem;flex:none;accent-color:var(--action)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,23rem),1fr));gap:1rem}.grid .panel{margin:0}
.skip{position:absolute;left:.5rem;top:.5rem;z-index:4;transform:translateY(-200%);background:var(--page);padding:.5rem}.skip:focus{transform:none}
:focus-visible{outline:2px solid var(--focus);outline-offset:3px}
.folder-links{display:flex;flex-wrap:wrap;gap:.5rem;list-style:none;padding:0;margin:.8rem 0}
.folder-links a{display:inline-flex;min-height:var(--control,44px);align-items:center;padding:.3rem .65rem;background:var(--page);border:1px solid var(--line);border-radius:.5rem;text-decoration:none}
.folder-links a[aria-current=page]{background:var(--action);color:var(--on-action);border-color:var(--action);font-weight:700}
form{display:grid;gap:.5rem}label{font-weight:650}input,textarea,select,button{width:100%;min-height:var(--control,44px);padding:.52rem .7rem;border-radius:.5rem;font:inherit}
input,textarea,select{background:var(--page);color:var(--ink);border:1px solid var(--line)}button{cursor:pointer;color:var(--on-action);background:var(--action);border:1px solid var(--action);font-weight:750;margin-top:.25rem}
textarea{resize:vertical;min-height:6rem;-webkit-text-security:disc}
button.secondary{color:var(--error);background:transparent;border-color:var(--error)}
.notice{border-color:var(--action)}.issued{border-color:var(--warning);color:var(--warning);background:var(--warning-bg)}
.issued code{display:block;color:var(--ink);padding:.7rem;background:var(--page);border:1px solid var(--line);border-radius:.5rem;overflow-wrap:anywhere;user-select:all;white-space:pre-wrap}
ul.secret-list,ul.tokens{list-style:none;margin:.5rem 0;padding:0}.secret-list li,.tokens li{border-top:1px solid var(--line);padding:.6rem 0;overflow-wrap:anywhere}
.tokens li div{display:grid;gap:.15rem}.tokens li form{margin-top:.5rem;max-width:13rem}.meta{color:var(--secondary);font-size:.9rem}
.spaced{margin-top:1rem}.active-folder{margin-bottom:1rem;overflow-wrap:anywhere}
@media(max-width:440px){header,.panel,.notice{padding:.75rem}.brand img{width:2.6rem;height:2.6rem}}"""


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
            f'<code aria-label="{t("Eenmalig getoond toegangstoken")}">{_escape(raw)}</code>'
            f'<p class="meta">{t("Token-ID")}: {_escape(token_id)}</p></section>')


def _folders(csrf, folders, selected, t):
    links = []
    for folder in folders:
        here = ' aria-current="page"' if folder == selected else ""
        link = "/?" + urlencode({"folder": folder})
        links.append(f'<li><a href="{_escape(link)}"{here}>{_escape(folder)}</a></li>')
    nav = ('<ul class="folder-links">' + "".join(links) + '</ul>'
           if links else f'<p class="muted">{t("Er zijn nog geen mappen.")}</p>')
    return (f'<section class="panel" aria-labelledby="folders"><h2 id="folders">{t("Mappen")}</h2>'
            f'<nav aria-label="{t("Mappen")}">' + nav + '</nav>'
            f'<p class="muted">{t("Selecteer een map om de inhoud te beheren. Bij toegang tot gekozen mappen worden submappen niet automatisch meegenomen.")}</p>'
            '<form method="post" action="/folders" autocomplete="off">'
            + _hidden("csrf", csrf) +
            f'<label for="new-folder">{t("Nieuwe map")}</label><input id="new-folder" name="name" required>'
            f'<button type="submit">{t("Map maken")}</button></form></section>')


def _secrets(csrf, selected, names, t):
    names_html = (f'<ul class="secret-list" aria-label="{t("Opgeslagen namen")}">'
                  + "".join(f'<li>{_escape(name)}</li>' for name in names) + '</ul>'
                  if names else f'<p class="muted">{t("In deze map is nog niets opgeslagen.")}</p>')
    return (f'<section class="panel" aria-labelledby="secrets"><h2 id="secrets">{t("Geheimen")}</h2>'
            f'<p class="muted">{t("Hier staan alleen de namen. Waarden worden niet teruggegeven aan deze beheerpagina.")}</p>'
            + names_html +
            '<form method="post" action="/secrets" autocomplete="off">'
            + _hidden("csrf", csrf) + _hidden("folder", selected) +
            f'<label for="secret-name">{t("Naam")}</label>'
            '<input name="name" id="secret-name" required>'
            f'<label for="secret-value">{t("Geheime waarde")}</label>'
            '<textarea name="value" id="secret-value" autocomplete="off" '
            'spellcheck="false" autocapitalize="off" rows="3" required></textarea>'
            f'<button type="submit">{t("Geheim opslaan")}</button></form></section>')


def _tokens(csrf, folders, selected, tokens, t, lang):
    rows = []
    for token in tokens:
        all_folders = token.get("all_folders") is True
        token_folders = token.get("folders")
        if not isinstance(token_folders, (tuple, list, set)) or not token_folders:
            token_folders = [token["folder"]] if token.get("folder") else []
        if not all_folders and selected not in token_folders:
            continue
        scope = t("Alle mappen, ook toekomstige") if all_folders else ", ".join(_escape(folder) for folder in token_folders)
        token_id = token["id"]
        label = token.get("label") or token_id
        rights = {"read": t("Lezen"), "write": t("Schrijven")}.get(token.get("access"), t("Onbekend"))
        revoked = bool(token.get("revoked"))
        expiry = _expiry(token.get("expires_at", token.get("expires")), t, lang)
        timing = (t("Ingetrokken") if revoked else t("Geen vervaldatum") if token.get("never_expires") is True
                  else t("Verloopt") + ": " + expiry)
        action = ""
        if not revoked:
            action = ('<form method="post" action="/revoke">'
                      + _hidden("csrf", csrf) + _hidden("id", token_id) +
                      f'<button type="submit" class="secondary" aria-label="{t("Token {label} intrekken", label=label)}">'
                      f'{t("Intrekken")}</button></form>')
        rows.append(f'<li><div><strong>{_escape(label)}</strong>'
                    f'<span class="meta">{t("Recht")}: {rights} · '
                    f'{timing}</span>'
                    f'<span class="meta">{t("Bereik")}: {scope}</span></div>' + action + '</li>')
    listing = (f'<ul class="tokens" aria-label="{t("Tokens voor deze map")}">' + "".join(rows) + '</ul>'
               if rows else f'<p class="muted">{t("Er zijn geen tokens voor deze map.")}</p>')
    choices = "".join(
        '<label class="choice"><input type="checkbox" name="folders" '
        f'value="{_escape(folder)}"{" checked" if folder == selected else ""}>'
        f'<span>{_escape(folder)}</span></label>' for folder in folders
    )
    return (f'<section class="panel" aria-labelledby="tokens"><h2 id="tokens">{t("Toegang voor agents")}</h2>'
            f'<p class="muted">{t("Maak per agent een eigen token met het minste benodigde recht. ")}'
            f'{t("Intrekken stopt de toegang via dat token.")}</p>'
            '<form method="post" action="/tokens" autocomplete="off">'
            + _hidden("csrf", csrf) +
            f'<label for="token-label">{t("Label voor de agent of app")}</label>'
            '<input name="label" id="token-label" required>'
            f'<fieldset><legend>{t("Bereik")}</legend>'
            '<label class="choice"><input type="radio" name="scope" value="selected" checked>'
            f'<span>{t("Alleen de hieronder aangevinkte mappen")}</span></label>'
            '<label class="choice"><input type="radio" name="scope" value="all">'
            f'<span>{t("Alle huidige én toekomstige mappen")}</span></label>'
            f'<p class="meta">{t("Voor alle mappen: vink eerst alle afzonderlijke mappen uit en bevestig hieronder.")}</p>'
            '<label class="choice"><input type="checkbox" name="confirm_all" value="yes">'
            f'<span>{t("Ik geef ook toegang tot mappen die later worden gemaakt.")}</span></label></fieldset>'
            f'<fieldset><legend>{t("Kies specifieke mappen")}</legend>' + choices +
            f'<p class="meta">{t("Toegang erft niet naar submappen.")}</p></fieldset>'
            f'<label for="token-access">{t("Recht op de gekozen mappen")}</label>'
            '<select name="access" id="token-access" required>'
            f'<option value="read">{t("Lezen")}</option><option value="write">{t("Schrijven")}</option></select>'
            f'<label for="token-ttl">{t("Geldigheid in uren")}</label>'
            '<input name="ttl_hours" id="token-ttl" type="number" value="24" min="1" max="720" step="1">'
            '<label class="choice"><input type="checkbox" name="no_expiry" value="yes">'
            f'<span>{t("Geen vervaldatum")}</span></label>'
            f'<p class="meta">{t("Vink dit alleen aan voor een vaste koppeling. Het aantal uren telt dan niet. Trek het token in zodra het niet meer nodig is.")}</p>'
            f'<button type="submit">{t("Toegangstoken maken")}</button></form>'
            f'<h3 class="spaced">{t("Eerder uitgegeven")}</h3>' + listing + '</section>')


def _admin_tokens(csrf, tokens, t, lang):
    rows = []
    for token in tokens:
        revoked = token["revoked"]
        timing = (t("Ingetrokken") if revoked else t("Geen vervaldatum") if token["never_expires"]
                  else t("Verloopt") + ": " + _expiry(token["expires_at"], t, lang))
        action = "" if revoked else (
            '<form method="post" action="/admin-revoke">' + _hidden("csrf", csrf) + _hidden("id", token["id"])
            + f'<button type="submit" class="secondary">{t("Intrekken")}</button></form>')
        rows.append(f'<li><strong>{_escape(token["label"])}</strong><p class="meta">{timing}</p>{action}</li>')
    listing = '<ul class="tokens">' + "".join(rows) + '</ul>'
    return (
        f'<section class="panel" aria-labelledby="admin-tokens"><h2 id="admin-tokens">{t("Beheerderstokens")}</h2>'
        f'<p>{t("Met dit token kun je via de API gewone tokens maken, bekijken en intrekken.")}</p>'
        f'<p class="muted">{t("Een beheerderstoken kan toegang tot alle mappen uitgeven. Gebruik het alleen voor vertrouwd beheer.")}</p>'
        '<form method="post" action="/admin-tokens" autocomplete="off">' + _hidden("csrf", csrf)
        + f'<label for="admin-label">{t("Label voor de agent of app")}</label><input id="admin-label" name="label" required>'
        + f'<label for="admin-ttl">{t("Geldigheid in uren")}</label>'
        '<input id="admin-ttl" name="ttl_hours" type="number" value="1" min="1" max="720" step="1">'
        '<label class="choice"><input type="checkbox" name="no_expiry" value="yes">'
        f'<span>{t("Geen vervaldatum")}</span></label>'
        '<label class="choice"><input type="checkbox" name="confirm_admin" value="yes" required>'
        f'<span>{t("Ik geef dit token het recht om andere tokens te beheren.")}</span></label>'
        f'<button type="submit">{t("Beheerderstoken maken")}</button></form>'
        f'<h3 class="spaced">{t("Eerder uitgegeven")}</h3>' + listing + '</section>')


def render(csrf, folders, selected, names, tokens, notice="", issued=None, lang="nl", admin_tokens=()):
    """Render a page. Raw issued credential is included only in the optional result panel."""
    lang = lang if lang in ("nl", "en") else "en"

    def t(key, **params):
        return _escape((EN[key] if lang == "en" else key).format(**params))

    active = bool(selected) and selected in folders
    header = ('<header><div class="brand"><img src="/icon.png" alt="" width="54" height="54">'
              '<div><p class="eyebrow">SECRETS SERVICE · 0.0.1 BETA</p>'
              '<h1>Simple AI Secrets Manager</h1>'
              f'<p class="muted">{t("Beheer geheimen en geef agents toegang per map.")}</p></div></div></header>')
    nl_selected = " selected" if lang == "nl" else ""
    en_selected = " selected" if lang == "en" else ""
    language = ('<form class="language" method="post" action="/language">'
                + _hidden("csrf", csrf) + _hidden("folder", selected) +
                f'<label for="lang">{t("Taal")}</label><select name="lang" id="lang">'
                f'<option value="nl" lang="nl"{nl_selected}>Nederlands</option>'
                f'<option value="en" lang="en"{en_selected}>English</option></select>'
                f'<button type="submit" class="ds-btn">{t("Toepassen")}</button></form>')
    navigation = (f'<div class="topbar"><nav aria-label="{t("Hoofdnavigatie")}"><a href="#folders">{t("Mappen")}</a>'
                  + (f'<a href="#secrets">{t("Geheimen")}</a><a href="#tokens">{t("Agenttoegang")}</a>' if active else "")
                  + f'<a href="#admin-tokens">{t("Beheerderstokens")}</a>' + language + '<form method="post" action="/logout">' + _hidden("csrf", csrf)
                  + f'<button type="submit" class="ds-btn">{t("Uitloggen")}</button></form></nav></div>')
    status = (f'<p class="notice" role="status">{_escape(notice)}</p>' if notice else "")
    if active:
        body = (f'<p class="active-folder">{t("Geselecteerde map")}: <strong>{_escape(selected)}</strong></p>'
                '<div class="grid">' + _secrets(csrf, selected, names, t) + _tokens(csrf, folders, selected, tokens, t, lang) + '</div>')
    else:
        body = f'<p class="panel muted">{t("Maak of selecteer een map om geheimen en toegang te beheren.")}</p>'
    body += _admin_tokens(csrf, admin_tokens, t, lang)
    return (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>Simple AI Secrets Manager</title><link rel="icon" href="/icon.png" type="image/png">'
            '<link rel="stylesheet" href="/style/tokens.css"><link rel="stylesheet" href="/style/base.css">'
            '<style>' + STYLE + f'</style></head><body><a class="skip" href="#main">{t("Naar inhoud")}</a>'
            + navigation + '<main id="main">' + header + status + _issued(issued, t) + _folders(csrf, folders, selected, t)
            + body + '</main></body></html>')
