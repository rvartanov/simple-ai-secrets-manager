"""Loopback HTTP integration: human vs API, scope decisions and locale."""
import http.client
import io
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from secrets_service.auth import Human
from secrets_service.store import Store
from secrets_service.web import LimitedServer, handler


class Gateway(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        data=Path(self.temp.name)
        self.human=Human(data)
        self.store=Store(data)
        self.bootstrap={"code":"fixture-code-AaaBbbCccDdd","expires":time.time()+300}
        if os.environ.get("TEST_HTTP_IN_MEMORY") == "1":
            self.n = 18888
            self.origin = f"http://127.0.0.1:{self.n}"
            self.handler = handler(self.store, self.human, self.n, bootstrap=self.bootstrap)
            return
        self.server=LimitedServer(("127.0.0.1",0),None)
        self.n=self.server.server_port
        self.origin=f"http://127.0.0.1:{self.n}"
        self.server.RequestHandlerClass=handler(self.store,self.human,self.n,bootstrap=self.bootstrap)
        t=threading.Thread(target=self.server.serve_forever,daemon=True);t.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self,path,body=None,headers=None):
        h=headers or {}
        if isinstance(body,dict):
            body=urlencode(body,doseq=True)
            h={"Content-Type":"application/x-www-form-urlencoded","Origin":self.origin,**h}
        if os.environ.get("TEST_HTTP_IN_MEMORY") == "1":
            payload = body.encode() if body is not None else b""
            headers = {"Host":f"127.0.0.1:{self.n}", "Content-Length":str(len(payload)), **h}
            lines = [f'{"POST" if body is not None else "GET"} {path} HTTP/1.1']
            lines += [f"{key}: {value}" for key, value in headers.items()]
            source = io.BytesIO(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
            output = io.BytesIO()
            class Request(self.handler):
                def setup(request):
                    request.rfile, request.wfile = source, output
                def finish(request):
                    pass
            Request(None, ("127.0.0.1", 1), None)
            class Reply:
                def makefile(self, mode):
                    return io.BytesIO(output.getvalue())
            response = http.client.HTTPResponse(Reply())
            response.begin()
            return response.status, response.headers, response.read().decode()
        conn=http.client.HTTPConnection("127.0.0.1",self.n,timeout=4)
        try:
            conn.request("GET" if body is None else "POST",path,body=body,headers=h)
            r=conn.getresponse();return r.status,r.headers,r.read().decode()
        finally:conn.close()

    def test_scoped_tokens_never_use_human_cookie_and_are_revocable(self):
        self.assertIn("Set up administrator login",self.request("/setup")[2])
        self.assertIn("Beheerlogin instellen",self.request("/setup",headers={"Accept-Language":"nl"})[2])
        fields={"username":"operator","password":"example-long-passphrase","repeat":"example-long-passphrase","code":self.bootstrap["code"]}
        self.assertEqual(self.request("/setup",{**fields,"code":"incorrect"})[0],400)
        status,h,_=self.request("/setup",fields)
        self.assertEqual(status,303)
        self.assertEqual(self.request("/setup",fields)[0],404)
        cookie=h["Set-Cookie"].split(";",1)[0]
        self.assertIn("HttpOnly",h["Set-Cookie"]);self.assertIn("SameSite=Strict",h["Set-Cookie"])
        self.assertEqual(self.request("/")[0],303)
        for view in ("agents","new","all","admins","admin-new","settings"):
            self.assertEqual(self.request("/?view="+view)[0],303)
        def post(path,fields):
            status,headers,page=self.request("/",headers={"Cookie":cookie})
            csrf=re.search(r'name="csrf"\s+value="([^"]+)',page)[1]
            return self.request(path,{**fields,"csrf":csrf},{"Cookie":cookie})
        self.assertEqual(post("/folders",{"name":"one"})[0],200)
        self.assertEqual(post("/folders",{"name":"two"})[0],200)
        self.assertEqual(post("/folders",{"name":"three"})[0],200)
        self.store.put("one","credential","dummy-only-value")
        f={"label":"agent","access":"read","ttl_hours":"6"}
        self.assertEqual(post("/tokens",{**f,"scope":"all"})[0],400)
        self.assertEqual(post("/tokens",{**f,"scope":"all","folders":["one"],"confirm_all":"yes"})[0],400)
        code,headers,page=post("/tokens",{**f,"scope":"selected","folders":["one","two"]})
        self.assertEqual(code,200)
        self.assertIn("no-store",headers["Cache-Control"])
        tokens=re.findall(r'(?:sas_|ssm_|sat_|ss_)?[A-Za-z0-9_-]{38,72}',page)
        token=next(t for t in tokens if self.store.grant(t,"one","read"))
        self.assertNotIn(token,self.request("/",headers={"Cookie":cookie})[2])
        self.assertNotIn("dummy-only-value",self.request("/",headers={"Cookie":cookie})[2])
        def api(path,folder,extra=None):
            body='{"folder":"'+folder+'","name":"credential"'+(',"value":"new-value"' if path=="put" else '')+'}'
            return self.request("/api/v1/"+path,body,
                {"Content-Type":"application/json","Authorization":"Bearer "+token,**(extra or {})})
        self.assertEqual(api("get","one")[0:1],(200,))
        self.assertEqual(api("get","three")[0],403)
        self.assertEqual(api("put","one")[0],403)
        self.assertEqual(api("get","one",{"Origin":self.origin})[0],403)
        self.assertEqual(post("/revoke",{"id":self.store.tokens()[0]["id"]})[0],200)
        self.assertEqual(api("get","one")[0],403)
        self.assertEqual(post("/tokens",{**f,"scope":"all","confirm_all":"yes"})[0],200)
        self.assertTrue(any(x["all_folders"] for x in self.store.tokens()))
        page=self.request("/?view=new",headers={"Cookie":cookie})[2]
        self.assertRegex(page, r'<input type="checkbox" name="no_expiry" value="yes">')
        self.assertEqual(post("/tokens",{**f,"scope":"selected","folders":["one"],"ttl_hours":"","no_expiry":"invalid"})[0],400)
        self.assertEqual(post("/tokens",{**f,"scope":"selected","folders":["one"],"ttl_hours":""})[0],400)
        code,_,page=post("/tokens",{**f,"scope":"selected","folders":["one"],"ttl_hours":"","no_expiry":"yes"})
        self.assertEqual(code,200)
        self.assertIn("No expiration",page)
        true_rows=[r for r in self.store.tokens() if r["never_expires"]]
        self.assertEqual(len(true_rows),1)
        self.assertEqual(true_rows[0]["folders"],["one"])
        self.assertIsNone(true_rows[0]["expires_at"])
        code,h,_=post("/language",{"lang":"nl","folder":"one"})
        self.assertEqual(code,303)
        self.assertIn("sas_lang=nl",h["Set-Cookie"])
        self.assertIn('lang="nl"',self.request("/",headers={"Cookie":cookie+"; sas_lang=nl"})[2])

    def test_admin_tokens_are_distinct_and_can_manage_only_regular_tokens(self):
        import json
        self.human.initialize("operator","example-long-passphrase")
        status, headers, _ = self.request("/login", {"username":"operator","password":"example-long-passphrase"})
        self.assertEqual(status,303)
        cookie=headers["Set-Cookie"].split(";",1)[0]
        self.store.create_folder("first")
        self.store.create_folder("second")
        self.store.put("first","fixture","fixture-value")
        _, regular=self.store.issue("*","non-admin","read_write",1)
        def admin_form(path, fields):
            _,_,page=self.request("/",headers={"Cookie":cookie})
            csrf=re.search(r'name="csrf"\s+value="([^"]+)',page)[1]
            return self.request(path,{**fields,"csrf":csrf},{"Cookie":cookie})
        fields={"label":"management","ttl_hours":"1"}
        self.assertEqual(admin_form("/admin-tokens",fields)[0],404)
        status,h,page=admin_form("/admin-tokens",{**fields,"confirm_admin":"yes"})
        self.assertEqual(status,200)
        self.assertIn("no-store",h["Cache-Control"])
        management=re.search(r"sasadm_[A-Za-z0-9_-]{43}",page)[0]
        self.assertNotIn(management,self.request("/",headers={"Cookie":cookie})[2])
        management_id=self.store.tokens(admin=True)[0]["id"]
        def api(path, body, bearer=management, extra=None):
            return self.request("/api/v1/"+path,json.dumps(body),
               {"Content-Type":"application/json","Authorization":"Bearer "+bearer,**(extra or {})})
        self.assertEqual(api("tokens/list",{}, regular)[0],403)
        self.assertEqual(api("tokens/list",{}, extra={"Origin":self.origin})[0],403)
        self.assertEqual(self.request("/api/v1/tokens/list","{}",{"Cookie":cookie,"Content-Type":"application/json"})[0],401)
        self.assertEqual(api("get",{"folder":"first","name":"fixture"})[0],403)
        self.assertEqual(api("put",{"folder":"first","name":"fixture","value":"no"})[0],403)
        data={"folders":["first"],"label":"reader","access":"read","ttl_hours":1}
        for ttl in (None,0,721,True,"1"):
            code,_,body = api("tokens/create",{**data,"ttl_hours":ttl})
            self.assertEqual(code,400)
            self.assertEqual(json.loads(body)["error"],"ttl_hours_must_be_integer_1_to_720")
        self.assertEqual(api("tokens/create",{**data,"access":"admin"})[0],400)
        self.assertEqual(api("tokens/create",{**data,"folders":"*"})[0],400)
        status,h,body=api("tokens/create",{**data,"ttl_hours":720})
        self.assertEqual(status,201)
        self.assertIn("no-store",h["Cache-Control"])
        reader=json.loads(body)
        listed = {row["id"]:row for row in self.store.tokens()}
        self.assertEqual(listed[reader["id"]]["expires_at"],self.store.tokens(admin=True)[0]["expires_at"])
        self.assertEqual(api("get",{"folder":"first","name":"fixture"},reader["token"])[0],200)
        self.assertEqual(api("get",{"folder":"second","name":"fixture"},reader["token"])[0],403)
        self.assertEqual(api("tokens/revoke",{"id":management_id})[0],404)
        status,_,body=api("tokens/list",{})
        self.assertEqual(status,200)
        self.assertNotIn(management_id,body)
        self.assertNotIn(reader["token"],body)
        self.assertEqual(api("tokens/revoke",{"id":reader["id"]})[0],200)
        self.assertEqual(api("get",{"folder":"first","name":"fixture"},reader["token"])[0],403)
        status,_,body = api("tokens/create",data)
        self.assertEqual(status,201)
        child = json.loads(body)["token"]
        policy = {"permissions":{"first":"read"},"default_access":None,"label":"fixture","ttl_hours":1}
        self.assertEqual(api("tokens/create",{**policy,"ttl_hours":None})[0],400)
        status,_,body = api("tokens/create",policy)
        self.assertEqual(status,201)
        mixed = json.loads(body)["token"]
        self.assertEqual(admin_form("/admin-revoke",{"id":management_id})[0],200)
        for token in (child,mixed):
            self.assertEqual(api("get",{"folder":"first","name":"fixture"},token)[0],403)
        self.assertEqual(api("get",{"folder":"first","name":"fixture"},regular)[0],200)
        self.assertEqual(api("tokens/list",{})[0],403)

    def test_admin_expiration_and_explicit_non_expiration(self):
        now=int(time.time())
        self.store.clock=lambda: now
        _, timed=self.store.issue_admin("short",1)
        _, indefinite=self.store.issue_admin("persistent",None)
        self.assertTrue(self.store.can_manage_tokens(timed))
        self.store.clock=lambda: now+3600
        self.assertFalse(self.store.can_manage_tokens(timed))
        self.assertTrue(self.store.can_manage_tokens(indefinite))

    def test_exact_folder_permissions_and_read_only_default(self):
        import json
        self.store.create_folder("Claude")
        self.store.create_folder("Claude/Other")
        self.store.create_folder("Grok")
        _,admin=self.store.issue_admin("operator",1)
        def api(path,body,token=admin):
            return self.request("/api/v1/"+path,json.dumps(body),
                    {"Content-Type":"application/json","Authorization":"Bearer "+token})
        base={"label":"mixed","ttl_hours":1,"permissions":{"Claude":"read_write","Grok":"none"},"default_access":"read"}
        self.assertEqual(api("tokens/create",base)[0],400)
        self.assertEqual(api("tokens/create",{**base,"confirm_all":True,"permissions":{"Absent":"read"}})[0],404)
        status,_,body=api("tokens/create",{**base,"confirm_all":True})
        self.assertEqual(status,201)
        grant=json.loads(body)
        self.store.create_folder("Future")
        for folder in ("Claude","Claude/Other","Future"):
            self.store.put(folder,"fixture","dummy")
            self.assertEqual(api("get",{"folder":folder,"name":"fixture"},grant["token"])[0],200)
            result=api("put",{"folder":folder,"name":"fixture","value":"synthetic"},grant["token"])[0]
            # A folder rule also covers its subfolders (Claude/Other), not unrelated folders.
            self.assertEqual(result,200 if folder in ("Claude","Claude/Other") else 403)
        self.assertEqual(api("get",{"folder":"Grok","name":"fixture"},grant["token"])[0],403)
        listing=json.loads(api("tokens/list",{})[2])["tokens"][0]
        self.assertEqual(listing["permissions"],base["permissions"])
        self.assertEqual(listing["default_access"],"read")
        self.assertEqual(api("tokens/revoke",{"id":grant["id"]})[0],200)
        self.assertEqual(api("get",{"folder":"Claude","name":"fixture"},grant["token"])[0],403)
        _,untouched=self.store.issue("Grok","legacy","write",1)
        self.assertTrue(self.store.grant(untouched,"Grok","write"))

    def test_folder_api_admin_creates_and_agent_creates_own_subfolders(self):
        import json
        _,admin=self.store.issue_admin("operator",1)
        def api(path,body,token=admin):
            return self.request("/api/v1/"+path,json.dumps(body),
                    {"Content-Type":"application/json","Authorization":"Bearer "+token})
        self.assertEqual(api("folders/create",{"name":"Infra"})[0],201)
        self.assertEqual(api("folders/create",{"name":"Mail"})[0],201)
        self.assertEqual(api("folders/create",{"name":"Infra"})[0],400)
        self.assertEqual(api("folders/create",{"name":"*"})[0],403)
        self.assertEqual(api("folders/create",{"name":"x","extra":1})[0],400)
        self.assertEqual(json.loads(api("folders/list",{})[2])["folders"],["Infra","Mail"])
        _,agent=self.store.issue(["Infra"],"infra writer","read_write",1)
        _,reader=self.store.issue(["Infra"],"infra reader","read",1)
        self.assertEqual(api("folders/list",{},agent)[0],403)
        self.assertEqual(api("folders/create",{"name":"Top"},agent)[0],403)
        self.assertEqual(api("folders/create",{"name":"Mail/sub"},agent)[0],403)
        self.assertEqual(api("folders/create",{"name":"Infra/dns"},reader)[0],403)
        self.assertEqual(api("folders/create",{"name":"Infra/dns"},agent)[0],201)
        self.assertEqual(api("folders/create",{"name":"Infra/dns/old"},agent)[0],201)
        self.assertEqual(api("put",{"folder":"Infra/dns","name":"k","value":"synthetic"},agent)[0],200)
        self.assertEqual(api("get",{"folder":"Infra/dns","name":"k"},reader)[0],200)
        self.assertEqual(api("put",{"folder":"Mail","name":"k","value":"synthetic"},agent)[0],403)
        self.assertEqual(api("folders/create",{"name":"Infra/dns"},"sas_"+"A"*43)[0],403)

    def test_folder_permissions_from_human_form(self):
        self.human.initialize("operator","example-long-passphrase")
        status,h,_=self.request("/login",{"username":"operator","password":"example-long-passphrase"})
        self.assertEqual(status,303)
        cookie=h["Set-Cookie"].split(";",1)[0]
        self.store.create_folder("Alpha: test")
        def post(**fields):
            _,_,page=self.request("/?view=policy",headers={"Cookie":cookie})
            csrf=re.search(r'name="csrf"\s+value="([^"]+)',page)[1]
            return self.request("/policy-tokens",{"csrf":csrf,**fields},{"Cookie":cookie})
        base={"label":"mixed","ttl_hours":"1","default_access":"read","permissions":["read_write:Alpha: test"]}
        code,_,page = post(**base)
        self.assertEqual(code,400)
        self.assertIn("Confirm read access to future folders.",page)
        code,_,page = post(**{**base,"permissions":["inherit"],"default_access":"none"})
        self.assertEqual(code,400)
        self.assertIn("Choose a permission for at least one folder.",page)
        self.assertEqual(post(**{**base,"permissions":["read_write:Alpha: test","write:Alpha: test"],"confirm_all":"yes"})[0],400)
        code,_,page=post(**base,confirm_all="yes")
        self.assertEqual(code,200)
        self.assertIn("Alpha: test: Read and write",page)
        token=re.search(r'sas_[A-Za-z0-9_-]{43}',page)[0]
        self.assertTrue(self.store.grant(token,"Alpha: test","write"))

    def test_operator_reveal_and_bound_save(self):
        from html import unescape
        self.human.initialize("operator","example-long-passphrase")
        session = self.human.start("operator","example-long-passphrase","loopback",origin=self.origin)
        cookie = {"Cookie":"sas_session="+session}
        target = {"folder":"Desk", "name":"same"}
        original = "\nsynthetic</textarea>&"
        other = "independent-fixture"
        for folder, value in (("Desk", original), ("Desk/Child", other)):
            self.store.create_folder(folder)
            self.store.put(folder, "same", value)
        reveal, save = "/secrets/reveal", "/secrets/update"

        def post(path, **fields):
            return self.request(path, {**target, "csrf":self.human.csrf(session,origin=self.origin,peer="loopback"), **fields}, cookie)

        def open_item():
            code, headers, page = post(reveal)
            self.assertEqual(code, 200)
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertNotIn(other, page)
            return re.search(r'name="binding" value="([^"]+)',page)[1], page

        for path in (reveal, save):
            self.assertEqual(self.request(path, headers=cookie)[0],404)
            for headers in ({}, {"Authorization":"Bearer fixture"}, {**cookie,"Host":"invalid"},
                            {**cookie,"Origin":"https://invalid"}):
                result = self.request(path, {**target,"csrf":self.human.csrf(session,origin=self.origin,peer="loopback")},headers)
                self.assertEqual(result[0],403)
                self.assertNotIn(other,result[2])
            for csrf in ({}, {"csrf":"stale"}):
                self.assertEqual(self.request(path,{**target,**csrf},cookie)[0],403)
        child = post(reveal, folder="Desk/Child")
        self.assertEqual(child[0],200)
        self.assertIn(other,child[2])
        self.assertNotIn("synthetic&lt;/textarea",child[2])
        self.assertEqual(post(reveal,folder="missing")[0],404)
        self.assertEqual(post(reveal,name="Same")[0],404)
        binding,page = open_item()
        self.assertNotIn(original,page)
        self.assertIn(original,unescape(page))
        self.assertEqual(post(save,folder="Desk/Child",binding=binding,value="bad")[0],409)
        self.assertEqual(self.store.get("Desk/Child","same"),other)
        binding,_ = open_item()
        self.assertEqual(post(save,name="absent",binding=binding,value="bad")[0],404)
        self.assertEqual(self.store.names("Desk"),["same"])
        binding,_ = open_item()
        self.store.put("Desk","same","updated by another client")
        self.assertEqual(post(save,binding=binding,value="outdated")[0],409)
        binding,_ = open_item()
        csrf = self.human.csrf(session,origin=self.origin,peer="loopback")
        fields = {**target,"binding":binding,"csrf":csrf,"value":"new synthetic value"}
        code,headers,body = self.request(save,fields,cookie)
        self.assertEqual(code,303)
        self.assertNotIn(fields["value"],str(headers)+body)
        self.assertEqual(self.request(save,fields,cookie)[0],403)
        self.assertNotIn(fields["value"],self.request(headers["Location"],headers=cookie)[2])
        self.assertIn(fields["value"],open_item()[1])
        self.assertEqual(Store(Path(self.temp.name)).get("Desk","same"),fields["value"])
        self.assertEqual(self.store.get("Desk/Child","same"),other)
        duplicate = post("/secrets",mode="create",value="accidental replacement")
        self.assertEqual(duplicate[0],409)
        self.assertEqual(post("/secrets",value="legacy duplicate")[0],409)
        self.assertEqual(self.store.get("Desk","same"),fields["value"])
        self.assertNotIn("accidental replacement",duplicate[2])
        _,page = open_item()
        stale = re.search(r'name="csrf" value="([^"]+)',page)[1]
        post(reveal)
        self.assertEqual(self.request(reveal,{**target,"csrf":stale},cookie)[0],403)
        csrf = self.human.csrf(session,origin=self.origin,peer="loopback")
        self.human.sessions[session].started_at -= 14400
        for path in (reveal,save):
            self.assertEqual(self.request(path,{**target,"csrf":csrf},cookie)[0],403)

    def test_editor_receipt_is_specific_to_session_and_item(self):
        self.human.initialize("operator","example-long-passphrase")
        sessions = [self.human.start("operator","example-long-passphrase","loopback",origin=self.origin)
                    for _ in range(2)]
        original = "fixture for both entries"
        self.store.create_folder("Work")
        for name in ("First", "Second"):
            self.store.put("Work", name, original)

        def post(path, session, name, **fields):
            return self.request(path, {"folder":"Work", "name":name,
                                "csrf":self.human.csrf(session,origin=self.origin,peer="loopback"), **fields},
                                {"Cookie":"sas_session="+session})

        for session, name in ((sessions[0], "Second"), (sessions[1], "First")):
            code,_,page = post("/secrets/reveal", sessions[0], "First")
            self.assertEqual(code,200)
            receipt = re.search(r'name="binding" value="([^"]+)',page)[1]
            code,_,page = post("/secrets/update", session, name,
                               binding=receipt, value="replacement fixture")
            self.assertEqual(code,409)
            self.assertNotIn(original,page)
            self.assertNotIn("replacement fixture",page)
            self.assertEqual(self.store.get("Work",name),original)

    def test_existing_special_values_survive_the_editor(self):
        import json
        from html import unescape
        self.human.initialize("operator","example-long-passphrase")
        session = self.human.start("operator","example-long-passphrase","loopback",origin=self.origin)
        cookie = {"Cookie":"sas_session="+session}
        self.store.create_folder("A")
        def submit(path, **extra):
            return self.request(path, {"csrf":self.human.csrf(session,origin=self.origin,peer="loopback"), "folder":"A", "name":"one", **extra},cookie)
        for value in ("", "\n\nline\n", "a\r\nb\rc", "\x00"*65536):
            self.store.put("A","one",value)
            code,_,page = submit("/secrets/reveal")
            self.assertEqual(code,200)
            binding = re.search(r'name="binding" value="([^"]+)',page)[1]
            text = unescape(re.search(r'<textarea[^>]*>\n(.*?)</textarea>',page,re.S)[1])
            if "\r" in value or "\0" in value:
                self.assertEqual(json.loads(text),value)
            self.assertEqual(submit("/secrets/update",binding=binding,value=text.replace("\n","\r\n"))[0],303)
            self.assertTrue(self.store.get("A","one")==value)

    def test_new_operator_workflow(self):
        self.human.initialize("operator","example-long-passphrase")
        session = self.human.start("operator","example-long-passphrase","loopback",origin=self.origin)
        cookie = {"Cookie":"sas_session="+session}
        def post(path, **fields):
            return self.request(path, {"csrf":self.human.csrf(session,origin=self.origin,peer="loopback"), **fields}, cookie)
        for folder in ("Claude","Claude/Child"):
            post("/folders",name=folder)
        code,headers,_ = post("/secrets",folder="Claude",name="first",value="fixture only",mode="create")
        self.assertEqual(code,303)
        self.assertIn("Secret saved.",self.request(headers["Location"],headers=cookie)[2])
        code,_,page = post("/policy-tokens",label="Claude",permissions=["read_write:Claude","inherit"],
                           ttl_hours="7",confirm_all="yes",default_access="read")
        self.assertEqual(code,200)
        bearer = re.search(r'sas_[A-Za-z0-9_-]{43}',page)[0]
        self.assertTrue(self.store.grant(bearer,"Claude","write"))
        self.assertTrue(self.store.grant(bearer,"Claude/Child","read"))
        self.assertTrue(self.store.grant(bearer,"Claude/Child","write"))
        self.assertEqual(post("/revoke",id=self.store.tokens()[0]["id"])[0],200)
        self.assertFalse(self.store.grant(bearer,"Claude","read"))
        code,headers,_ = post("/appearance",lang="nl",theme="dark")
        self.assertEqual(code,303)
        prefs = [line.split(";",1)[0] for line in headers.get_all("Set-Cookie")]
        self.assertCountEqual(prefs, ["sas_lang=nl", "sas_theme=dark"])
        applied = {"Cookie":"; ".join([cookie["Cookie"], *prefs])}
        page = self.request(headers["Location"],headers=applied)[2]
        self.assertIn('lang="nl" data-theme="dark"',page)
        self.assertIn("Instellingen opgeslagen.",page)
    def test_search_api_returns_names_only_within_readable_folders(self):
        import json
        for folder in ("Ai","Mail"):
            self.store.create_folder(folder)
        self.store.put("Ai","Cloud Example","synthetic-needle-value")
        self.store.put("Mail","cloud relay","synthetic")
        _,reader=self.store.issue(["Ai"],"reader","read",1)
        _,admin=self.store.issue_admin("operator",1)
        def api(body,token=reader,**extra):
            return self.request("/api/v1/search",json.dumps(body),
                    {"Content-Type":"application/json","Authorization":"Bearer "+token,**extra})
        code,_,raw=api({"query":"cloud"})
        self.assertEqual(code,200)
        self.assertEqual(json.loads(raw),{"folders":[],"items":[{"folder":"Ai","name":"Cloud Example"}],"truncated":False})
        self.assertNotIn("needle",raw)
        self.assertEqual(json.loads(api({"query":"needle"})[2])["items"],[])
        self.assertEqual(json.loads(api({"query":"cloud"},admin)[2]),{"folders":[],"items":[],"truncated":False})
        self.assertEqual(json.loads(api({"query":"a"},admin)[2])["folders"],["Ai","Mail"])
        self.assertEqual(api({"query":""})[0],400)
        self.assertEqual(api({"query":"x"*129})[0],400)
        self.assertEqual(api({"query":"cloud","folder":"Ai"})[0],400)
        self.assertEqual(api({"query":1})[0],400)
        self.assertEqual(api({"query":"cloud"},"sas_"+"A"*43)[0],403)
        self.assertEqual(api({"query":""},"sas_"+"A"*43)[0],403)
        self.assertEqual(api({"query":"cloud"},Origin=self.origin)[0],403)

    def test_operator_search_page_lists_names_never_values(self):
        self.human.initialize("operator","example-long-passphrase")
        session = self.human.start("operator","example-long-passphrase","loopback",origin=self.origin)
        cookie = {"Cookie":"sas_session="+session+"; sas_lang=en"}
        for folder in ("Ai","Ai/archive"):
            self.store.create_folder(folder)
        self.store.put("Ai","Cloud <Example>","synthetic-needle-value")
        self.store.put("Ai/archive","old cloud","synthetic")
        code,_,page = self.request("/?view=search&q=cloud",headers=cookie)
        self.assertEqual(code,200)
        self.assertIn("Cloud &lt;Example&gt;",page)
        self.assertIn("old cloud",page)
        self.assertIn('value="cloud"',page)
        self.assertNotIn("needle",page)
        page = self.request("/?view=search&q=needle",headers=cookie)[2]
        self.assertIn("Nothing found",page)
        self.assertNotIn("Cloud",page)
        self.assertEqual(self.request("/?view=search",headers=cookie)[0],200)
        page = self.request("/?view=search&q=%22%3E%3Cscript%3E",headers=cookie)[2]
        self.assertIn('value="&quot;&gt;&lt;script&gt;"',page)
        self.assertNotIn("<script>",page)
        self.assertEqual(self.request("/?view=search&q="+"x"*129,headers=cookie)[0],400)
        self.assertIn('id="vault-search"',self.request("/",headers=cookie)[2])
        self.assertEqual(self.request("/?view=search&q=cloud")[0],303)

    def test_gateway_session_boundary(self):
        devices = Path(self.temp.name)/"devices"
        devices.touch(mode=0o600)
        devices.write_text("192.0.2.1 192.0.2.2")
        hosts = ("vault.example:8443","vault.example:9443")
        gateway = handler(self.store,self.human,self.n,device_file=devices,private_tls_hosts=hosts)
        if os.environ.get("TEST_HTTP_IN_MEMORY") == "1":
            self.handler = gateway
        else:
            self.server.RequestHandlerClass = gateway
        self.human.initialize("operator","example-long-passphrase")
        def headers(host=hosts[0],peer="192.0.2.1"):
            return {"Host":host,"X-Forwarded-Host":host,"X-Forwarded-Proto":"https",
                    "X-Forwarded-For":peer,"Origin":"https://"+host}
        code,h,_ = self.request("/login",{"username":"operator","password":"example-long-passphrase"},headers())
        self.assertEqual(code,303)
        cookie = h["Set-Cookie"].split(";",1)[0]
        self.assertTrue(cookie.startswith("__Host-sas_session="))
        self.assertIn("; Secure",h["Set-Cookie"])
        self.assertIn("; Path=/",h["Set-Cookie"])
        self.assertNotIn("Domain=",h["Set-Cookie"])
        status,_,page = self.request("/",headers={**headers(),"Cookie":cookie})
        self.assertEqual(status,200)
        csrf = re.search(r'name="csrf"\s+value="([^"]+)',page)[1]
        for context in (headers(hosts[1]),headers(peer="192.0.2.2")):
            self.assertEqual(self.request("/",headers={**context,"Cookie":cookie})[0],303)
            self.assertEqual(self.request("/folders",{"csrf":csrf,"name":"Fixture"},
                                          {**context,"Cookie":cookie})[0],403)
        self.assertEqual(self.store.folders(),[])
        self.assertEqual(self.request("/folders",{"csrf":csrf,"name":"Fixture"},
                                      {**headers(),"Cookie":cookie})[0],200)
        legacy = cookie.removeprefix("__Host-")
        for context in (headers(),{}):
            self.assertEqual(self.request("/",headers={**context,"Cookie":legacy})[0],303)

    def test_recheck_shares_login_limit_and_checks_peer(self):
        password = "example-long-passphrase"
        self.human.initialize("operator",password)
        session = self.human.start("operator",password,"loopback",origin=self.origin)
        data = self.human.sessions[session]
        data.verified_at -= 300
        stale = data.verified_at
        self.assertFalse(self.human.recheck(session,password,origin=self.origin,peer="another"))
        for _ in range(6):
            self.assertFalse(self.human.recheck(session,"incorrect",origin=self.origin,peer="loopback"))
        self.assertIsNone(self.human.start("operator",password,"loopback",origin=self.origin,previous=session))
        self.assertFalse(self.human.recheck(session,password,origin=self.origin,peer="loopback"))
        self.assertEqual(data.verified_at,stale)

    def test_freshness_burst_and_metadata(self):
        from unittest.mock import patch
        self.human.initialize("operator","example-long-passphrase")
        self.store.create_folder("Fixture folder")
        target = {"folder":"Fixture folder","name":"Fixture name"}
        credentials = {"username":"operator","password":"example-long-passphrase"}
        def login(previous=None):
            code,headers,_ = self.request("/login",credentials,{"Cookie":previous} if previous else {})
            self.assertEqual(code,303)
            return headers["Set-Cookie"].split(";",1)[0]
        def post(path,**fields):
            _,_,page = self.request("/",headers={"Cookie":cookie})
            csrf = re.search(r'name="csrf"\s+value="([^"]+)',page)[1]
            return self.request(path,{"csrf":csrf,**target,**fields},{"Cookie":cookie})
        with patch("secrets_service.auth.time.monotonic",return_value=1000) as clock:
            cookie = login()
            self.assertEqual(post("/secrets",value="synthetic value")[0],200)
            for _ in range(12):
                code,_,page = post("/secrets/reveal")
                self.assertEqual(code,200)
            self.assertEqual(post("/secrets/reveal")[0],429)
            old = cookie
            cookie = login(old)
            self.assertNotEqual(old,cookie)
            self.assertEqual(self.request("/",headers={"Cookie":old})[0],303)
            self.assertEqual(len(self.human.sessions),1)
            self.assertEqual(post("/secrets/reveal")[0],429)
            clock.return_value += 60
            code,_,page = post("/secrets/reveal")
            self.assertEqual(code,200)
            receipt = re.search(r'name="binding" value="([^"]+)',page)[1]
            clock.return_value = 1300
            for path,fields in (("/secrets/update",{"binding":receipt,"value":"replacement"}),
                                ("/secrets/reveal",{})):
                code,_,page = post(path,**fields)
                self.assertEqual(code,401)
                self.assertIn('action="/recheck"',page)
                self.assertNotIn("replacement",page)
                self.assertNotIn("synthetic value",page)
            self.assertEqual(self.store.get(target["folder"],target["name"]),"synthetic value")
            self.assertEqual(self.request("/login",{**credentials,"password":"incorrect"})[0],401)
            self.assertEqual(post("/secrets/reveal")[0],401)
            def recheck(password,extra=None):
                _,_,prompt = post("/secrets/reveal")
                csrf = re.search(r'name="csrf" value="([^"]+)',prompt)[1]
                return self.request("/recheck",{"csrf":csrf,"password":password},{"Cookie":cookie,**(extra or {})})
            self.assertEqual(recheck(credentials["password"],{"Origin":"https://invalid"})[0],403)
            self.assertEqual(self.request("/recheck",{"csrf":"invalid","password":credentials["password"]},{"Cookie":cookie})[0],403)
            code,headers,page = recheck("incorrect")
            self.assertEqual(code,401)
            self.assertNotIn("incorrect",page)
            self.assertIn("no-store",headers["Cache-Control"])
            self.assertEqual(post("/secrets/reveal")[0],401)
            code,headers,page = recheck(credentials["password"])
            self.assertEqual(code,303)
            self.assertIsNone(headers.get("Set-Cookie"))
            self.assertNotIn(credentials["password"],str(headers)+page)
            self.assertEqual(len(self.human.sessions),1)
            self.assertEqual(post("/secrets/update",binding=receipt,value="replacement")[0],409)
            code,_,page = post("/secrets/reveal")
            self.assertEqual(code,200)
            receipt = re.search(r'name="binding" value="([^"]+)',page)[1]
            self.assertEqual(post("/secrets/update",binding=receipt,value="replacement")[0],303)
            clock.return_value = 1000 + 14400
            self.assertEqual(self.request("/",headers={"Cookie":cookie})[0],303)
        with self.store._connection() as conn:
            records = list(conn.execute("SELECT * FROM audit"))
            self.assertEqual(records[0].keys(),["recorded_at","action","actor"])
            self.assertEqual([r["action"] for r in records],["secret.create"]+["secret.reveal"]*14+["secret.edit"])
            self.assertTrue(all(r["actor"]=="human" and type(r["recorded_at"]) is int for r in records))
