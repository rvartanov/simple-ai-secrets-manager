from html.parser import HTMLParser
from unittest import TestCase
from urllib.parse import parse_qs, urlsplit

from secrets_service.ui import render


class Inspector(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.href = []
        self.current = None
        self.tags = []
        self.inputs = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        data = dict(attrs)
        if "href" in data:
            self.href.append(data["href"])
        if tag == "form":
            self.current = (data["action"], data["method"], {})
            self.forms.append(self.current)
        if self.current and tag == "input":
            self.inputs.append((self.current[0], data))
        if self.current and tag in {"input", "select", "textarea"}:
            self.current[2][data.get("name")] = data.get("value")

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


class UITest(TestCase):
    def test_mobile_no_script_empty_dashboard(self):
        html = render("csrf-demo", [], "", [], [])
        doc = Inspector(html)
        self.assertIn('width=device-width', html)
        self.assertIn("0.0.1 BETA", html)
        self.assertIn("/icon.png", doc.href)
        self.assertNotIn("script", doc.tags)
        self.assertEqual(doc.forms,[("/language", "post", {"csrf":"csrf-demo","folder":"","lang":None}),
                                    ("/logout", "post", {"csrf":"csrf-demo"}),
                                    ("/folders", "post", {"csrf":"csrf-demo","name":None}),
                                    ("/admin-tokens", "post", {"csrf":"csrf-demo","label":None,"ttl_hours":"1","no_expiry":"yes","confirm_admin":"yes"})])
        self.assertIn("/style/tokens.css", doc.href)
        self.assertIn("/style/base.css", doc.href)
        self.assertIn("niet automatisch meegenomen", html)

    def test_scoped_forms_and_other_tokens_hidden(self):
        folder = 'Project X & Y'
        records = [
            {"id":"id-A","folder":"other","folders":["other",folder],"all_folders":False,
             "label":"Agent A","access":"read","expires_at":1900000000,"revoked":False},
            {"id":"id-revoked","folder":folder,"label":"Ingetrokken test","access":"write","expires":1900000000,"revoked":True},
            {"id":"id-other","folder":"other","label":"Ander token","access":"write","expires":1900000000,"revoked":False},
        ]
        html = render("csrf-demo",[folder,"other"],folder,["sleutel"],records)
        doc = Inspector(html)
        forms = {a: (m, f) for a,m,f in doc.forms}
        self.assertEqual(set(forms),{"/language","/logout","/folders","/secrets","/tokens","/revoke","/admin-tokens"})
        self.assertTrue(all(m=="post" and f.get("csrf")=="csrf-demo" for m,f in forms.values()))
        self.assertEqual(forms["/secrets"][1],{"csrf":"csrf-demo","folder":folder,"name":None,"value":None})
        fields = [attrs for action, attrs in doc.inputs if action == "/tokens"]
        self.assertNotIn("folder", forms["/tokens"][1])
        self.assertEqual([(a["value"], "checked" in a) for a in fields if a["name"] == "folders"],
                         [(folder, True), ("other", False)])
        self.assertEqual([(a["value"], "checked" in a) for a in fields if a["name"] == "scope"],
                         [("selected", True), ("all", False)])
        confirm = next(a for a in fields if a["name"] == "confirm_all")
        self.assertEqual(confirm["value"], "yes")
        self.assertNotIn("checked", confirm)
        self.assertIn("Bereik: other, Project X &amp; Y", html)
        self.assertIn("UTC", html)
        self.assertEqual(forms["/revoke"][1]["id"],"id-A")
        self.assertIn("Ingetrokken test",html)
        self.assertNotIn("Ander token",html)
        self.assertTrue(any(parse_qs(urlsplit(v).query).get("folder")==[folder] for v in doc.href))
        self.assertIn('aria-current="page"',html)

    def test_dynamic_fields_cannot_make_markup(self):
        x = '<img src=x onerror="alert(1)">'
        html = render(x,[x],x,[x],
                      [{"id":x,"folder":x,"label":x,"access":x,"expires":x,"revoked":False}],
                      notice=x,issued=(x,x))
        self.assertNotIn(x,html)
        self.assertIn('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;',html)
        self.assertEqual(Inspector(html).tags.count("img"),1)

    def test_issued_raw_only_in_result_panel_not_on_refresh(self):
        x = "TOKEN_DEMO_VALUE"
        record = {"id":"demo","folder":"F","label":"agent","access":"read","expires":"morgen","revoked":False,
                  "secret":x,"value":x,"raw_token":x}
        first = render("csrf",["F"],"F",[],[record],issued=("demo",x))
        second = render("csrf",["F"],"F",[],[record])
        self.assertEqual(first.count(x),1)
        self.assertIn("Nieuw toegangstoken",first)
        self.assertNotIn(x,second)
        self.assertNotIn("Nieuw toegangstoken",second)

    def test_unknown_folder_does_not_render_write_forms_or_names(self):
        html=render("csrf",["ok"],"unknown",["not-shown"],[])
        self.assertEqual(len(Inspector(html).forms),4)
        self.assertNotIn("not-shown",html)

    def test_all_scope_listed_on_each_folder_without_implicit_prefix(self):
        token = {"id":"demo","all_folders":True,"expires_at":1900000000,"label":"Alle-agent","access":"read"}
        explicit = {"id":"other","folders":["Parent"],"label":"Alleen-ouder","access":"read"}
        for selected in ("Parent", "Parent/Child"):
            with self.subTest(selected=selected):
                html = render("csrf", ["Parent", "Parent/Child"], selected, [], [token, explicit])
                self.assertIn("Alle-agent", html)
                self.assertIn("Bereik: Alle mappen, ook toekomstige", html)
                self.assertEqual("Alleen-ouder" in html, selected == "Parent")

    def test_bilingual_active_empty_and_locale_switch(self):
        rows = [{"id":"t1","label":'<App & "x">',"all_folders":True,"access":"read","expires_at":1900000000},
                {"id":"t2","label":"Older","folder":"F","access":"write","revoked":True}]
        en = render("csrf", ["F"], "F", ["Name X"], rows, issued=("t1","SAMPLE"), lang="en")
        nl = render("csrf", ["F"], "F", ["Name X"], rows, issued=("t1","SAMPLE"), lang="nl")
        for value in ("Agent access", "Only the folders selected below", "Previously issued",
                      "All current and future folders", "All folders, including future ones",
                      "Revoke token &lt;App &amp; &quot;x&quot;&gt;", "Permission: Read", "Revoked",
                      "Expires: 2030-03-17", "One-time access token", 'value="en" lang="en" selected'):
            self.assertIn(value, en)
        for value in ("Toegang voor agents", "Geheime waarde", "Intrekken", "Ingetrokken",
                      "Verloopt: 17-03-2030", 'value="nl" lang="nl" selected'):
            self.assertIn(value, nl)
        self.assertIn('<html lang="en">', en)
        self.assertIn('<html lang="nl">', nl)
        self.assertIn(("/language", "post", {"csrf":"csrf","folder":"F","lang":None}), Inspector(en).forms)
        self.assertIn("There are no folders yet.", render("csrf", [], "", [], [], lang="en"))
        self.assertIn("Nothing has been saved in this folder.", render("csrf", ["F"], "F", [], [], lang="en"))
        self.assertNotIn("Geheime waarde", en)
