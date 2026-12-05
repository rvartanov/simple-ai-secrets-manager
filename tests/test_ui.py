from html.parser import HTMLParser
from unittest import TestCase

from secrets_service.ui import render, route


class Inspector(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.href = []
        self.inputs = []
        self.tags = []
        self.ids = []
        self.labels = []
        self.current = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        data = dict(attrs)
        if "id" in data: self.ids.append(data["id"])
        if tag=="label" and "for" in data: self.labels.append(data["for"])
        if "href" in data: self.href.append(data["href"])
        if tag=="form":
            self.current = (data["action"],data["method"])
            self.forms.append(self.current)
        if self.current and tag=="input": self.inputs.append((self.current[0],data))

    def handle_endtag(self, tag):
        if tag=="form": self.current=None


class UITest(TestCase):
    def page(self,view,lang="nl",**changes):
        args=dict(csrf="csrf",folders=["Project X & Y","Hoi"],selected="Project X & Y",
                  names=["sleutel"],
                  tokens=[{"id":"test","folders":["Project X & Y"],"label":"Agent A","access":"read_write","never_expires":True}],
                  view=view,lang=lang)
        return render(**(args | changes))

    def test_mobile_shell_is_bilingual_no_script_required(self):
        for lang in ("nl","en"):
            for view in ("vault","agents","new","all","policy","admins","admin-new","settings"):
                with self.subTest(lang=lang,view=view):
                    html=self.page(view,lang)
                    doc=Inspector(html)
                    self.assertIn('width=device-width',html)
                    self.assertIn(f'<html lang="{lang}">',html)
                    self.assertEqual(doc.tags.count("h1"),1)
                    self.assertNotIn("script",doc.tags)
                    self.assertIn("/style/tokens.css",doc.href)
                    self.assertIn("/style/base.css",doc.href)
                    self.assertEqual(len(doc.ids),len(set(doc.ids)))
                    self.assertTrue(set(doc.labels)<=set(doc.ids))
                    self.assertIn('aria-current=',html)

    def test_vault_keeps_secret_and_token_forms_separate(self):
        html=self.page("vault")
        doc=Inspector(html)
        self.assertEqual(set(doc.forms),{("/folders","post"),("/secrets/reveal","post")})
        self.assertIn("/?view=add&amp;folder=Project+X+%26+Y",html)
        self.assertIn(("/secrets","post"),Inspector(self.page("add")).forms)
        self.assertIn('aria-label="sleutel tonen en bewerken"',html)
        self.assertIn("Project X &amp; Y",html)
        self.assertIn("sleutel",html)
        self.assertNotIn("Agent A",html)
        agents=self.page("agents")
        self.assertIn("Agent A",agents)
        self.assertIn("Lezen en schrijven",agents)
        self.assertIn("Geen vervaldatum",agents)
        self.assertNotIn("sleutel",agents)
        self.assertEqual(Inspector(agents).forms,[("/revoke","post")])
        self.assertIn("Bevestig intrekken",agents)
        self.assertIn("Token Agent A intrekken",agents)
        self.assertIn("Token-ID: <code>test</code>",agents)

    def test_global_scope_requires_a_distinct_form_and_consent(self):
        normal=Inspector(self.page("new"))
        glob=Inspector(self.page("all"))
        admin=Inspector(self.page("admin-new"))
        def field(doc,name):
            return [d for _,d in doc.inputs if d["name"]==name]
        self.assertEqual([x["value"] for x in field(normal,"scope")],["selected"])
        self.assertEqual([x["value"] for x in field(glob,"scope")],["all"])
        self.assertEqual([x["value"] for x in field(normal,"folders")],["Project X & Y","Hoi"])
        self.assertFalse(field(glob,"folders"))
        self.assertFalse(field(normal,"confirm_all"))
        self.assertIn("required",field(glob,"confirm_all")[0])
        self.assertIn("required",field(admin,"confirm_admin")[0])
        self.assertEqual(field(admin,"ttl_hours")[0]["value"],"1")
        self.assertIn("Lezen en schrijven",self.page("new"))

    def test_invalid_folder_and_empty_states(self):
        html=self.page("vault",selected="unknown",names=["not-shown"])
        self.assertNotIn("not-shown",html)
        self.assertNotIn(("/secrets","post"),Inspector(html).forms)
        self.assertIn("There are no folders yet.",self.page("vault","en",folders=[],selected=""))
        self.assertNotIn(("/tokens","post"),Inspector(self.page("new",folders=[])).forms)
        self.assertIn("Back to overview",self.page("admin-new","en"))
        self.assertEqual(route("new","X & Y"),"/?view=new&folder=X+%26+Y")

    def test_dynamic_fields_cannot_make_markup_and_token_appears_once(self):
        x = '<img src=x onerror="alert(1)">'
        rows=[{"id":x,"label":x,"access":x,"folders":[x]}]
        first=self.page("agents",tokens=rows,notice=x,issued=(x,x))
        self.assertNotIn(x,first)
        self.assertEqual(Inspector(first).tags.count("img"),1)
        self.assertIn("/static/copy-issued.js",first)
        token="TOKEN_DEMO_VALUE"
        issued=self.page("agents",issued=("a",token))
        self.assertEqual(issued.count(token),1)
        self.assertNotIn(token,self.page("agents"))

    def test_settings_isolated(self):
        settings=self.page("settings","en",theme="dark")
        self.assertIn('lang="en" data-theme="dark"',settings)
        self.assertEqual(Inspector(settings).forms,[("/appearance","post"),("/logout","post")])
        self.assertNotIn("/appearance",self.page("vault"))
