"""Loopback private vault UI with a separate scoped JSON API."""
import argparse
import getpass
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
import hmac
from urllib.parse import parse_qs,urlsplit

from . import DISPLAY_VERSION
from .auth import Human, read_private
from .store import Store
from .ui import VIEWS, render
from .web_strings import EN as WEB_EN, text as translate


def login_page(notice="",lang="en"):
    raw=('<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Secrets Service · Inloggen</title><link rel="icon" href="/icon.png"><link rel="stylesheet" href="/style/tokens.css">'
            '<style>body{background:var(--panel-page,#f4f6f5);color:var(--text,#172b35);font:1rem/1.5 system-ui,sans-serif;margin:0}main{max-width:29rem;margin:2.5rem auto;padding:1rem}'
            'p{color:inherit}input,button{box-sizing:border-box;font:inherit;width:100%;margin:.3rem 0 1rem;padding:.7rem;min-height:44px}'
            'input{color:inherit;background:var(--panel,#fff);border:1px solid #68817a;border-radius:.45rem}'
            'button{background:var(--action,#006b5b);color:white;font-weight:700;border:0;border-radius:.45rem}input:focus-visible,button:focus-visible{outline:3px solid #b4e8ff}'
            'img{border-radius:8px;vertical-align:middle}</style><main><img src="/icon.png" width="56" height="56" alt=""><h1>Secrets Service</h1>'
            f'<p>Simple AI Secrets Manager · {DISPLAY_VERSION} · MegaVibe</p>'
            '<p>Beheer je mappen en geef agents alleen toegang tot wat nodig is.</p>'
            + (f'<p role="status">{escape(notice)}</p>' if notice else "") +
            '<form method="post" action="/login"><label for="username">Gebruikersnaam</label>'
            '<input required id="username" name="username" autocomplete="username" maxlength="48">'
            '<label for="password">Wachtwoord</label><input required id="password" type="password" name="password" autocomplete="current-password" maxlength="240">'
            '<button type="submit">Inloggen</button></form></main></html>')

    if lang=="en":
        raw=raw.replace('lang="nl"','lang="en"')
        for key in ("Inloggen","Beheer je mappen en geef agents alleen toegang tot wat nodig is.","Gebruikersnaam","Wachtwoord"):
            raw=raw.replace(key,WEB_EN[key])
    return raw


def setup_page(notice="",lang="en"):
    start=login_page(notice,lang).split('<form method="post" action="/login">')[0]
    raw=start.replace('<h1>Secrets Service</h1>','<h1>Beheerlogin instellen</h1>')+(
        '<form method="post" action="/setup"><label for="username">Gebruikersnaam</label>'
        '<input required id="username" name="username" value="admin" autocomplete="username" maxlength="48">'
        '<label for="password">Nieuwe wachtwoordzin (minstens 16 tekens)</label>'
        '<input required id="password" type="password" name="password" autocomplete="new-password" minlength="16" maxlength="240">'
        '<label for="repeat">Herhaal je wachtwoord</label><input required id="repeat" name="repeat" type="password" autocomplete="new-password" maxlength="240">'
        '<label for="setup">Eenmalige installatiecode</label><input required id="setup" type="password" name="code" maxlength="64" autocomplete="off">'
        '<button type="submit">Beheerlogin aanmaken</button></form></main></html>')

    if lang=="en":
        for key in ("Beheerlogin instellen","Gebruikersnaam","Nieuwe wachtwoordzin (minstens 16 tekens)","Herhaal je wachtwoord","Eenmalige installatiecode","Beheerlogin aanmaken"):
            raw=raw.replace(key,WEB_EN[key])
    return raw


def service_credential(name,limit):
    root=os.environ.get("CREDENTIALS_DIRECTORY")
    if not root:return None
    if name not in ("bootstrap","vault-master","devices"):raise ValueError()
    directory=Path(root)
    if not directory.is_absolute() or directory.parent!=Path("/run/credentials"):raise ValueError()
    path=directory/name
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:return None
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        if not (stat.S_ISREG(m.st_mode) and m.st_uid in (0,os.geteuid()) and stat.S_IMODE(m.st_mode) in (0o400,0o440,0o600) and m.st_size<=limit):
            raise OSError("Untrusted service credential")
        data=f.read(limit+1)
        if len(data)>limit:raise OSError("Oversize")
        return data


def device_list(path):
    cred=os.environ.get("CREDENTIALS_DIRECTORY")
    if cred and path==Path(cred)/"devices":
        raw=service_credential("devices",4096)
        if raw is None:raise OSError("Unavailable devices")
    else:
        raw=read_private(path,4096)
    return raw.decode("ascii").split()


def data_path(path):
    p=path.absolute()
    configured=os.environ.get("STATE_DIRECTORY")
    if configured and p==Path(configured) and p.is_symlink() and p.lstat().st_uid==0:
        actual=p.resolve()
        if actual.parent==Path("/var/lib/private") and actual.name==p.name:
            return actual
    return p


class LimitedServer(ThreadingHTTPServer):
    _slots=threading.BoundedSemaphore(16)
    def process_request(self,request,address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request,address)
        except BaseException:
            self._slots.release()
            raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self._slots.release()


def handler(store,human,port,serve_host="",device_file=None,bootstrap=None,private_tls_hosts=()):
    loop=f"127.0.0.1:{port}"
    trusted=frozenset([*private_tls_hosts,*([serve_host] if serve_host else [])])
    changes=threading.RLock()
    setup_attempts={}

    def setup_active():
        return bool(bootstrap and not human.file.exists() and not human.file.is_symlink() and bootstrap["expires"]>time.time())

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(8)

        def log_message(self,*_): pass

        def response(self,code,content,kind="text/html; charset=utf-8",other=None):
            data=content if isinstance(content,bytes) else content.encode()
            self.send_response(code)
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store, max-age=0")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","same-origin")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
            self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
            for key,val in (other.items() if isinstance(other,dict) else other or ()): self.send_header(key,val)
            self.end_headers();self.wfile.write(data)

        def json(self,code,data):
            self.response(code,json.dumps(data,ensure_ascii=False),"application/json; charset=utf-8")

        def gate(self):
            host=self.headers.get_all("Host") or []
            src=self.headers.get_all("X-Forwarded-For") or []
            proto=self.headers.get_all("X-Forwarded-Proto") or []
            forwarded_host=self.headers.get_all("X-Forwarded-Host") or []
            if self.client_address[0]!="127.0.0.1" or self.headers.get("Tailscale-Funnel-Request") is not None:
                return False
            if host==[loop] and not (src or proto or forwarded_host or self.headers.get("Forwarded")):
                self.origin="http://"+loop
                self.peer="loopback"
                return True
            if (len(host)==1 and host[0] in trusted and proto==["https"] and forwarded_host==host and len(src)==1
                    and self.headers.get("Forwarded") is None and self.headers.get("X-Forwarded-Port") is None):
                try:
                    peer=ipaddress.ip_address(src[0])
                    devices={ipaddress.ip_address(line) for line in device_list(device_file)}
                except (ValueError,OSError):return False
                if peer in devices:
                    self.origin="https://"+host[0]
                    self.peer=str(peer)
                    return True
            return False

        def cookies(self):
            parts=self.headers.get_all("Cookie") or []
            cookies=SimpleCookie()
            if len(parts)==1 and len(parts[0])<=3000:
                try:cookies.load(parts[0])
                except Exception: return SimpleCookie()
            return cookies

        def session(self):
            cookies=self.cookies()
            return cookies["sas_session"].value if "sas_session" in cookies else ""

        def language(self):
            cookies=self.cookies()
            if "sas_lang" in cookies and cookies["sas_lang"].value in ("nl","en"):
                return cookies["sas_lang"].value
            for entry in self.headers.get("Accept-Language","").split(",")[:12]:
                base=entry.split(";",1)[0].strip().lower().split("-",1)[0]
                if base in ("nl","en"): return base
            return "en"

        def theme(self):
            cookie=self.cookies().get("sas_theme")
            return cookie.value if cookie and cookie.value in ("light","dark") else "system"

        def login_page(self,notice=""):
            lang=self.language()
            return login_page(translate(notice,lang),lang)

        def setup_page(self,notice=""):
            lang=self.language()
            return setup_page(translate(notice,lang),lang)

        def cookie(self,payload,age):
            secure="; Secure" if self.origin.startswith("https:") else ""
            return f"sas_session={payload}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict"+secure

        def read_form(self,kind,limit,list_fields=()):
            length=self.headers.get_all("Content-Length") or []
            if (self.headers.get("Transfer-Encoding") is not None or len(length)!=1 or
                not length[0].isdigit() or not 0<int(length[0])<=limit or
                self.headers.get_content_type()!=kind):raise ValueError()
            raw=self.rfile.read(int(length[0])).decode("utf-8")
            if kind=="application/json":
                def strict_pairs(pairs):
                    result=dict(pairs)
                    if len(result)!=len(pairs): raise ValueError()
                    return result
                obj=json.loads(raw,object_pairs_hook=strict_pairs)
                if not isinstance(obj,dict):raise ValueError()
                return obj
            raw=parse_qs(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=140 if list_fields else 6,errors="strict")
            if any(len(v)!=1 for k,v in raw.items() if k not in list_fields):raise ValueError()
            return {k:v if k in list_fields else v[0] for k,v in raw.items()}

        def overview(self,csrf,selected="",notice="",issued=None,status=200,view="vault"):
            folders=store.folders() if view in ("vault","new","all","policy") else []
            if selected not in folders: selected=folders[0] if folders and view=="vault" else ""
            self.response(status,render(csrf,folders,selected,store.names(selected) if view=="vault" and selected else [],
                                        store.tokens() if view=="agents" else [],
                                        admin_tokens=store.tokens(admin=True) if view=="admins" else [],
                                        notice=translate(notice,self.language()),issued=issued,lang=self.language(),
                                        view=view,theme=self.theme()))

        def do_GET(self):
            if not self.gate():
                return self.response(403,self.login_page("Deze ingang is niet toegestaan."))
            u=urlsplit(self.path)
            assets={"/icon.png":("icon.png","image/png"),"/mascot.png":("mascot.png","image/png"),
                    "/static/copy-issued.js":("copy-issued.js","text/javascript; charset=utf-8"),
                    "/style/tokens.css":("tokens.css","text/css; charset=utf-8"),"/style/base.css":("base.css","text/css; charset=utf-8")}
            if u.path in assets:
                f,kind=assets[u.path]
                try:raw=(Path(__file__).with_name("static")/f).read_bytes()
                except OSError:return self.response(404,"Bestand niet beschikbaar.","text/plain; charset=utf-8")
                return self.response(200,raw,kind)
            if u.path in ("/setup","/login") and setup_active():
                return self.response(200,self.setup_page())
            if u.path=="/login":
                return self.response(200,self.login_page())
            if u.path!="/":
                return self.response(404,"Niet gevonden.","text/plain; charset=utf-8")
            try:
                csrf=human.csrf(self.session())
                if not csrf:return self.response(303,b"","text/plain",{"Location":"/login"})
                args=parse_qs(u.query,max_num_fields=3)
                view=args.get("view",["vault"])[0]
                if view not in VIEWS:
                    return self.response(404,"Not found.","text/plain; charset=utf-8")
                return self.overview(csrf,args.get("folder",[""])[0],view=view)
            except (ValueError,TypeError,KeyError,OSError):
                return self.response(503,self.login_page("De kluis is tijdelijk niet beschikbaar."))

        def api(self):
            if self.headers.get_all("Origin") is not None:
                return self.json(403,{"error":"api_client_required"})
            admin_action = {"/api/v1/tokens/list":"list","/api/v1/tokens/create":"create",
                            "/api/v1/tokens/revoke":"revoke"}.get(self.path)
            if not admin_action and self.path not in ("/api/v1/get","/api/v1/put"):
                return self.json(404,{"error":"not_found"})
            values=self.headers.get_all("Authorization") or []
            if len(values)!=1 or not values[0].startswith("Bearer ") or len(values[0])>128:
                return self.json(401,{"error":"token_required"})
            op="read" if self.path.endswith("/get") else "write"
            try:
                form=self.read_form("application/json",131_072)
                if admin_action:
                    with changes:
                        if not store.can_manage_tokens(values[0][7:]):
                            return self.json(403,{"error":"denied"})
                        if admin_action=="list" and not form:
                            return self.json(200,{"tokens":store.tokens()})
                        if admin_action=="revoke" and set(form)=={"id"}:
                            store.revoke(form["id"])
                            return self.json(200,{"revoked":True})
                        if admin_action=="create" and set(form) in (
                                {"permissions","default_access","label","ttl_hours"},
                                {"permissions","default_access","label","ttl_hours","confirm_all"}):
                            default=form["default_access"]
                            if (default is not None and form.get("confirm_all") is not True
                                    or default is None and "confirm_all" in form):
                                raise ValueError()
                            token_id,bearer=store.issue_policy(form["permissions"],default,form["label"],form["ttl_hours"])
                            return self.json(201,{"id":token_id,"token":bearer})
                        if admin_action=="create" and set(form) in (
                                {"folders","label","access","ttl_hours"},
                                {"folders","label","access","ttl_hours","confirm_all"}):
                            folders=form["folders"]
                            if folders=="*" and form.get("confirm_all") is True:
                                scope="*"
                            elif isinstance(folders,list) and "confirm_all" not in form:
                                scope=folders
                            else:
                                raise ValueError()
                            token_id,bearer=store.issue(scope,form["label"],form["access"],form["ttl_hours"])
                            return self.json(201,{"id":token_id,"token":bearer})
                        raise ValueError()
                if set(form)!=( {"folder","name"} if op=="read" else {"folder","name","value"}) or any(not isinstance(v,str) for v in form.values()):
                    raise ValueError()
                folder,name=form["folder"],form["name"]
                token=values[0][7:]
                with changes:
                    if not store.grant(token,folder,op):
                        return self.json(403,{"error":"denied"})
                    if op=="read":
                        return self.json(200,{"value":store.get(folder,name)})
                    store.put(folder,name,form["value"])
                    return self.json(200,{"saved":True})
            except KeyError:
                return self.json(404,{"error":"not_found"})
            except (ValueError,TypeError):
                return self.json(400,{"error":"invalid_request"})
            except OSError:
                return self.json(503,{"error":"unavailable"})

        def do_POST(self):
            if not self.gate():return self.json(403,{"error":"unexpected_origin"})
            if self.path.startswith("/api/v1/"):return self.api()
            if self.headers.get_all("Origin")!=[self.origin]:
                return self.response(403,self.login_page("Open de beheerpagina opnieuw."))
            return_view={"/tokens":"new","/admin-tokens":"admin-new","/admin-revoke":"admins",
                         "/revoke":"agents","/appearance":"settings","/policy-tokens":"policy"}.get(self.path,"vault")
            try:
                form=self.read_form("application/x-www-form-urlencoded",262_144,("folders",) if self.path=="/tokens" else ("permissions",) if self.path=="/policy-tokens" else ())
                if self.path=="/setup":
                    with changes:
                        if not setup_active():return self.response(404,self.login_page("Instellen is niet beschikbaar."))
                        attempts=[t for t in setup_attempts.get(self.peer,[]) if time.monotonic()-t<180]
                        if len(attempts)>=6:return self.response(429,self.setup_page("Te veel pogingen. Wacht even."))
                        if set(form)!={"username","password","repeat","code"}:raise ValueError()
                        if not hmac.compare_digest(form["code"].encode(),bootstrap["code"].encode()) or form["password"]!=form["repeat"]:
                            setup_attempts[self.peer]=[*attempts,time.monotonic()]
                            return self.response(400,self.setup_page("Controleer de eenmalige code en beide wachtwoorden."))
                        human.initialize(form["username"],form["password"])
                        session=human.start(form["username"],form["password"],self.peer)
                        return self.response(303,b"","text/plain",{"Location":"/","Set-Cookie":self.cookie(session,14400)})
                if self.path=="/login":
                    if set(form)!={"username","password"}:raise ValueError()
                    session=human.start(form["username"],form["password"],self.peer)
                    if session is None: return self.response(401,self.login_page("Aanmelding niet gelukt. Controleer je gegevens of probeer straks opnieuw."))
                    return self.response(303,b"","text/plain",{"Location":"/","Set-Cookie":self.cookie(session,14400)})
                session=self.session()
                if not (csrf:=human.csrf(session,consume=form.pop("csrf",""))):
                    return self.response(403,self.login_page("Sessie of formulier is verlopen. Open de pagina opnieuw."))
                selected=form.get("folder","")
                issued=None
                if self.path=="/appearance" and set(form)=={"lang","theme"} and form["lang"] in ("nl","en") and form["theme"] in ("system","light","dark"):
                    secure="; Secure" if self.origin.startswith("https:") else ""
                    # Two independent Set-Cookie fields cannot be folded into one.
                    prefs=[("Set-Cookie",f"sas_{key}={form[key]}; Path=/; Max-Age=31536000; SameSite=Strict"+secure)
                           for key in ("lang","theme")]
                    return self.response(303,b"","text/plain",[("Location","/?view=settings"),*prefs])
                if self.path=="/language" and set(form) in ({"lang"},{"lang","folder"}) and form["lang"] in ("nl","en"):
                    from urllib.parse import urlencode
                    location="/?"+urlencode({"folder":selected}) if selected in store.folders() else "/"
                    secure="; Secure" if self.origin.startswith("https:") else ""
                    return self.response(303,b"","text/plain",{"Location":location,"Set-Cookie":
                        f"sas_lang={form['lang']}; Path=/; Max-Age=31536000; SameSite=Strict"+secure})
                if self.path=="/logout" and not form:
                    human.logout(session)
                    return self.response(303,b"","text/plain",{"Location":"/login","Set-Cookie":self.cookie("",0)})
                if self.path=="/folders" and set(form)=={"name"}:
                    store.create_folder(form["name"]);selected=form["name"]
                    notice="Map aangemaakt."
                elif self.path=="/secrets" and set(form)=={"folder","name","value"}:
                    store.put(selected,form["name"],form["value"]);notice="Geheim opgeslagen."
                elif self.path=="/tokens" and {"scope","label","access","ttl_hours"}<=set(form)<={"scope","label","access","ttl_hours","folders","confirm_all","no_expiry"}:
                    return_view="all" if form["scope"]=="all" else "new"
                    folders=form.get("folders",[])
                    if form["scope"]=="all" and form.get("confirm_all")=="yes" and not folders:
                        scope="*"
                    elif form["scope"]=="selected" and folders and form.get("confirm_all") is None:
                        scope=folders
                        selected=folders[0]
                    else:raise ValueError()
                    indefinite=form.get("no_expiry")
                    if indefinite not in (None,"yes"):raise ValueError()
                    ttl=None if indefinite=="yes" else int(form["ttl_hours"])
                    with changes: issued=store.issue(scope,form["label"],form["access"],ttl)
                    notice="Token aangemaakt. Dit is de enige keer dat je de waarde ziet."
                elif self.path=="/policy-tokens" and {"permissions","default_access","label","ttl_hours"}<=set(form)<={"permissions","default_access","label","ttl_hours","confirm_all","no_expiry"}:
                    default=form["default_access"]
                    if default == "none" and "confirm_all" not in form:
                        default=None
                    elif default!="read" or form.get("confirm_all")!="yes":
                        raise ValueError()
                    rules={}
                    for row in form["permissions"]:
                        if row=="inherit":continue
                        access,folder=row.split(":",1)
                        if folder in rules:raise ValueError()
                        rules[folder]=access
                    indefinite=form.get("no_expiry")
                    if indefinite not in (None,"yes"): raise ValueError()
                    ttl=None if indefinite=="yes" else int(form["ttl_hours"])
                    with changes: issued=store.issue_policy(rules,default,form["label"],ttl)
                    notice="Token aangemaakt. Dit is de enige keer dat je de waarde ziet."
                elif self.path=="/admin-tokens" and {"label","ttl_hours","confirm_admin"}<=set(form)<={"label","ttl_hours","confirm_admin","no_expiry"}:
                    if form["confirm_admin"]!="yes" or form.get("no_expiry") not in (None,"yes"):raise ValueError()
                    ttl=None if form.get("no_expiry")=="yes" else int(form["ttl_hours"])
                    with changes: issued=store.issue_admin(form["label"],ttl)
                    notice="Token aangemaakt. Dit is de enige keer dat je de waarde ziet."
                elif self.path=="/admin-revoke" and set(form)=={"id"}:
                    with changes:store.revoke(form["id"],admin=True)
                    notice="Token ingetrokken."
                elif self.path=="/revoke" and set(form)=={"id"}:
                    with changes:store.revoke(form["id"])
                    notice="Token ingetrokken."
                else:
                    return self.response(404,"Niet gevonden.","text/plain; charset=utf-8")
                view={"/tokens":"agents","/policy-tokens":"agents","/admin-tokens":"admins","/admin-revoke":"admins",
                      "/revoke":"agents"}.get(self.path,"vault")
                return self.overview(csrf,selected,notice,issued,view=view)
            except (ValueError,TypeError,KeyError):
                csrf=human.csrf(self.session())
                if csrf:return self.overview(csrf,"","Niet verwerkt. Controleer map, naam en looptijd.",status=400,view=return_view)
                if self.path=="/setup" and setup_active():return self.response(400,self.setup_page("Controleer de invoer."))
                return self.response(400,self.login_page("Ongeldige invoer."))
            except OSError:
                return self.response(503,self.login_page("De kluis is tijdelijk niet beschikbaar."))
    return Handler


def main():
    parser=argparse.ArgumentParser(description="Simple AI Secrets Manager by MegaVibe")
    parser.add_argument("--version",action="version",version=f"Secrets Service {DISPLAY_VERSION}")
    parser.add_argument("command",nargs="?",choices=("serve","init"),default="serve")
    parser.add_argument("--data",type=Path,default=Path.home()/".local/state/secrets-service")
    parser.add_argument("--user",default="admin",help="Human operator username for init")
    parser.add_argument("--replace-admin",action="store_true",help="Replace existing human login during init")
    parser.add_argument("--port",type=int,default=8888)
    parser.add_argument("--trusted-serve-host",default="")
    parser.add_argument("--trusted-device-file",type=Path)
    parser.add_argument("--trusted-private-host",action="append",default=[],
                        help="Exact authority of a separate TLS gateway bound only to the private Tailnet IP, never Funnel")
    args=parser.parse_args()
    if not 1024<=args.port<=65535 or bool(args.trusted_serve_host or args.trusted_private_host)!=bool(args.trusted_device_file):
        parser.error("Use a non-privileged port and configure both Serve options or neither.")
    if args.trusted_serve_host and not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,230}\.ts\.net(?::[0-9]{2,5})?",args.trusted_serve_host):
        parser.error("Use the exact Tailscale HTTPS authority ending in .ts.net.")
    if len(args.trusted_private_host)>5 or any(not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,230}\.[a-z]{2,24}:[0-9]{2,5}", h)
            or not 1<=int(h.rsplit(":",1)[1])<=65535 for h in args.trusted_private_host):
        parser.error("Use an explicit private HTTPS DNS authority and port.")
    os.umask(0o077)
    try:
        directory=data_path(args.data)
        human=Human(directory)
        if args.command=="init":
            if not sys.stdin.isatty():raise ValueError("Initialize from a private interactive terminal.")
            a=getpass.getpass("Kies een sterk beheerderswachtwoord: ")
            b=getpass.getpass("Nogmaals: ")
            if a!=b:raise ValueError("Passwords differ.")
            human.initialize(args.user,a,args.replace_admin)
            print("Human login configured. The password was not printed.")
            return
        settings=service_credential("bootstrap",600)
        bootstrap=json.loads(settings) if settings else None
        if bootstrap and (not re.fullmatch(r"[A-Za-z0-9_-]{20,64}",bootstrap["code"]) or not isinstance(bootstrap["expires"],int)):
            raise ValueError()
        if human.file.exists() or not (bootstrap and bootstrap["expires"]>time.time()): human.state()
        if args.trusted_device_file:
            ips=device_list(args.trusted_device_file)
            if not ips or len(ips)>64:raise ValueError()
            for v in ips:ipaddress.ip_address(v)
        key=service_credential("vault-master",32)
        with LimitedServer(("127.0.0.1",args.port),handler(Store(directory,master_key=key),human,args.port,args.trusted_serve_host,args.trusted_device_file,bootstrap,args.trusted_private_host)) as server:
            print(f"Secrets Service {DISPLAY_VERSION} listening on 127.0.0.1:{args.port}",flush=True)
            server.serve_forever()
    except KeyboardInterrupt:return
    except (OSError,ValueError,KeyError):
        sys.exit("Secrets Service kon niet starten. Controleer init, poort en privébestanden.")
