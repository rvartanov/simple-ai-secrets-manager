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
        # ("/","get") is the folder picker: navigation only, no csrf and no secret data.
        self.assertEqual(set(doc.forms),{("/","get"),("/folders","post"),("/secrets/reveal","post")})
        self.assertFalse([d for action,d in doc.inputs if action=="/" and d.get("name")=="csrf"])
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
        self.assertIn("Back to Admin tokens",self.page("admin-new","en"))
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


class WorkspaceTest(TestCase):
    """Mobile-first workspace: findability, empty states, separated admin, plain choices."""
    page = UITest.page

    def editor(self,lang="nl"):
        return self.page("vault",lang,folders=["Project X & Y"],names=[],editor=("sleutel","waarde","bind",False))

    def test_every_view_and_state_renders_in_both_languages(self):
        old={"id":"old","label":"Oud","folders":["Hoi"],"access":"read","revoked":True}
        gone={"id":"gone","label":"Weg","folders":["Hoi"],"access":"read","expires_at":1}
        policy={"id":"pol","label":"Mix","permissions":{"Hoi":"write"},"default_access":"read","never_expires":True}
        for lang in ("nl","en"):
            pages=[self.page(v,lang) for v in ("vault","add","agents","new","all","policy","admins","admin-new","settings")]
            pages+=[self.page("vault",lang,folders=[],selected=""),self.page("vault",lang,names=[]),
                    self.page("agents",lang,tokens=[old,gone,policy],issued=("id","TOKEN"),notice="x"),
                    self.page("agents",lang,tokens=[]),self.page("new",lang,folders=[]),
                    self.page("policy",lang,folders=[]),self.page("add",lang,selected="weg"),
                    self.page("vault",lang,notice="fout",error=True),self.editor(lang)]
            for html in pages:
                with self.subTest(lang=lang):
                    doc=Inspector(html)
                    self.assertEqual(doc.tags.count("h1"),1)
                    self.assertEqual(len(doc.ids),len(set(doc.ids)))
                    self.assertTrue(set(doc.labels)<=set(doc.ids))
                    self.assertIn("viewport-fit=cover",html)
                    self.assertIn('content="telephone=no"',html)

    def test_folder_picker_and_per_folder_access(self):
        html=self.page("vault")
        self.assertIn('<select id="folder-pick" name="folder">',html)
        self.assertIn('<option value="Project X &amp; Y" selected>',html)
        self.assertNotIn("folder-pick",self.page("vault",folders=["Project X & Y"]))
        self.assertIn('href="/?view=new&amp;folder=Project+X+%26+Y"',html)
        new=Inspector(self.page("new",selected="Hoi"))
        checked=[d["value"] for _,d in new.inputs if d.get("name")=="folders" and "checked" in d]
        self.assertEqual(checked,["Hoi"])

    def test_secret_rows_keep_a_deliberate_reveal_per_name(self):
        html=self.page("vault",names=["a","b"])
        doc=Inspector(html)
        self.assertEqual(doc.forms.count(("/secrets/reveal","post")),2)
        reveal=[d for action,d in doc.inputs if action=="/secrets/reveal"]
        self.assertEqual(sorted(d["name"] for d in reveal),["csrf","csrf","folder","folder","name","name"])
        self.assertIn("Geheimen (2)",html)
        self.assertNotIn("/secrets/reveal",self.page("vault",names=[]))

    def test_empty_states_offer_the_next_step(self):
        empty=self.page("vault","en",names=[])
        self.assertIn("Nothing has been saved in this folder.",empty)
        self.assertEqual(empty.count("/?view=add&amp;folder="),1)
        first=Inspector(self.page("vault","en",folders=[],selected=""))
        self.assertEqual(first.forms,[("/folders","post")])
        self.assertIn("Create a folder in the vault first.",self.page("new","en",folders=[]))

    def test_admin_is_separate_from_everyday_navigation(self):
        for view in ("vault","agents","new"):
            self.assertNotIn("view=admins",self.page(view))
        settings=self.page("settings","en")
        self.assertIn('href="/?view=admins"',settings)
        self.assertIn('aria-current="location"',self.page("admins"))
        self.assertIn("An admin token can issue access to all folders.",self.page("admin-new","en"))

    def test_plain_access_choice_keeps_field_values(self):
        doc=Inspector(self.page("new"))
        access=[d for _,d in doc.inputs if d.get("name")=="access"]
        self.assertEqual([d["value"] for d in access],["read","write","read_write"])
        self.assertEqual([d["value"] for d in access if "checked" in d],["read"])
        self.assertTrue(all(d["type"]=="radio" for d in access))

    def test_finished_tokens_fold_away_without_revoke(self):
        old={"id":"old","label":"Oud","folders":["Hoi"],"access":"read","revoked":True}
        html=self.page("agents",tokens=[old])
        self.assertIn("Geen actieve tokens.",html)
        self.assertIn("Ingetrokken of verlopen (1)",html)
        self.assertEqual(Inspector(html).forms,[])

    def test_identifier_fields_avoid_phone_autocorrect(self):
        for html,field in ((self.page("add"),'id="name"'),(self.page("vault"),'id="new-folder"')):
            tag=html.split(field,1)[1].split(">",1)[0]
            self.assertIn('autocapitalize="off"',tag)
            self.assertIn('autocorrect="off"',tag)
        editor=self.editor()
        self.assertIn("/secrets/update",editor)
        self.assertIn('name="binding" value="bind"',editor)
        self.assertIn("Terug naar Project X &amp; Y",editor)
        self.assertIn("/static/clear-private.js",editor)
