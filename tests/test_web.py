"""Loopback HTTP integration: human vs API, scope decisions and locale."""
import http.client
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
        self.server=LimitedServer(("127.0.0.1",0),None)
        self.n=self.server.server_port
        self.origin=f"http://127.0.0.1:{self.n}"
        self.bootstrap={"code":"fixture-code-AaaBbbCccDdd","expires":time.time()+300}
        self.server.RequestHandlerClass=handler(self.store,self.human,self.n,bootstrap=self.bootstrap)
        t=threading.Thread(target=self.server.serve_forever,daemon=True);t.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self,path,body=None,headers=None):
        h=headers or {}
        if isinstance(body,dict):
            body=urlencode(body,doseq=True)
            h={"Content-Type":"application/x-www-form-urlencoded","Origin":self.origin,**h}
        conn=http.client.HTTPConnection("127.0.0.1",self.n,timeout=4)
        try:
            conn.request("GET" if body is None else "POST",path,body=body,headers=h)
            r=conn.getresponse();return r.status,dict(r.getheaders()),r.read().decode()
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
        page=self.request("/",headers={"Cookie":cookie})[2]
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
