from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from secrets_service.store import AUDIT_CAP, Store


class StoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root/"vault"
        self.now = 1850000000
        self.store = Store(self.directory,clock=lambda:self.now)

    def test_audit_first_full_table(self):
        with self.store._connection(write=True) as conn:
            for stamp in range(AUDIT_CAP+1):
                self.now = stamp
                self.store._audit(conn,"secret.create","human")
                if stamp >= AUDIT_CAP-2:
                    rows = conn.execute("SELECT COUNT(*),MIN(recorded_at),MAX(recorded_at) FROM audit")
                    self.assertEqual(tuple(rows.fetchone()),
                                     (min(stamp+1,AUDIT_CAP),max(0,stamp+1-AUDIT_CAP),stamp))

    def test_audit_upgrade_boundary_and_rollback(self):
        with self.store._connection(write=True) as conn:
            conn.executemany("INSERT INTO audit VALUES (?, 'secret.create', 'human')",
                             ((i,) for i in range(AUDIT_CAP + 7)))
            conn.execute("DELETE FROM audit WHERE rowid=9")
        store = Store(self.directory)
        def events():
            with store._connection() as conn:
                return [r[0] for r in conn.execute("SELECT recorded_at FROM audit ORDER BY rowid")]
        before = events()
        self.assertEqual(before,[i for i in range(6,AUDIT_CAP+7) if i!=8])
        with self.assertRaises(RuntimeError):
            with store._connection(write=True) as conn:
                store._audit(conn,"secret.create","human")
                self.assertEqual(conn.execute("SELECT count(*) FROM audit").fetchone()[0],AUDIT_CAP)
                raise RuntimeError("synthetic rollback")
        self.assertEqual(events(),before)
        store.clock = lambda: 1  # Retention follows insertion order across clock changes.
        with store._connection(write=True) as conn:
            store._audit(conn,"secret.create","human")
        self.assertEqual(events(),before[1:]+[1])

    def test_concurrent_issue_and_revoke_leave_no_active_child(self):
        admin_id, manager = self.store.issue_admin("management",1)
        other = Store(self.directory,clock=lambda:self.now)
        ready = threading.Barrier(2)
        def issue():
            ready.wait(timeout=5)
            try:
                return other.issue("*","worker","read",1,manager=manager)[1]
            except PermissionError:
                return None
        self.store.create_folder("Work")
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(issue)
            ready.wait(timeout=5)
            self.store.revoke(admin_id,admin=True)
            token = result.result(timeout=5)
        if token is not None:
            self.assertFalse(other.grant(token,"Work","read"))
        self.assertFalse(other.can_manage_tokens(manager))
        self.assertTrue(all(row["revoked"] for row in other.tokens()))

    def test_exact_case_sensitive_scope_inherited_by_subfolders_only(self):
        folders = ["Agents","Agents/special","Other","agents"]
        for folder in folders:
            self.store.create_folder(folder)
            self.store.put(folder,"API_TOKEN","secret-in-"+folder)
        _,token = self.store.issue("Agents","fixture worker","read",24)
        self.assertTrue(self.store.grant(token,"Agents","read"))
        self.assertTrue(self.store.grant(token,"Agents/special","read"))
        self.store.create_folder("Agentsx")
        for other in ("Agentsx","Other","agents","missing"):
            with self.subTest(other=other):self.assertFalse(self.store.grant(token,other,"read"))
        self.assertFalse(self.store.grant(token,"Agents","write"))
        self.assertEqual(self.store.folders(),sorted(folders+["Agentsx"]))
        self.assertEqual(self.store.names("Agents"),["API_TOKEN"])

    def test_read_write_expiry_and_revocation(self):
        self.store.create_folder("jobs")
        for access,wants in (("read",(True,False)),("write",(False,True)),("read-write",(True,True))):
            with self.subTest(access=access):
                _,token = self.store.issue("jobs",access,access,1)
                self.assertEqual((self.store.grant(token,"jobs","read"),self.store.grant(token,"jobs","write")),wants)
        identifier, expiring = self.store.issue("jobs","expiring","read",1)
        revoked, token = self.store.issue("jobs","revoked","read",2)
        self.now += 3_599
        self.assertTrue(self.store.grant(expiring,"jobs","read"))
        self.store.revoke(revoked)
        self.assertFalse(self.store.grant(token,"jobs","read"))
        self.now += 1
        self.assertFalse(self.store.grant(expiring,"jobs","read"))
        self.store.revoke(revoked)
        info={x["id"]:x for x in self.store.tokens()}
        self.assertEqual(info[revoked]["revoked_at"],self.now-1)
        self.assertTrue(info[revoked]["revoked"])
        self.assertFalse(info[identifier]["revoked"])
        for row in info.values():
            self.assertNotIn("bearer",row)
            self.assertNotIn("bearer_hash",row)
            self.assertIsInstance(row["expires_at"],int)

    def test_non_expiring_tokens_use_an_explicit_scope_and_remain_revocable(self):
        self.store.create_folder("jobs")
        self.store.create_folder("other")
        ident,permanent=self.store.issue("jobs","fixed connector","read",None)
        expid,expiring=self.store.issue("jobs","ordinary","read",24)
        for not_explicit in (0,-1,"never",True):
            with self.assertRaises(ValueError):
                self.store.issue("jobs","bad","read",not_explicit)
        self.now+=10*365*24*3600
        self.assertTrue(self.store.grant(permanent,"jobs","read"))
        self.assertFalse(self.store.grant(permanent,"other","read"))
        self.assertFalse(self.store.grant(permanent,"jobs","write"))
        self.assertFalse(self.store.grant(expiring,"jobs","read"))
        rows={r["id"]:r for r in self.store.tokens()}
        self.assertTrue(rows[ident]["never_expires"])
        self.assertIsNone(rows[ident]["expires_at"])
        self.assertFalse(rows[expid]["never_expires"])
        self.assertIsInstance(rows[expid]["expires_at"],int)
        # Editing the stored expiry cannot widen another token without its MAC.
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            conn.execute("UPDATE tokens SET expires_at=-1 WHERE id=?", (expid,))
        self.assertFalse(self.store.grant(expiring,"jobs","read"))
        self.store.revoke(ident)
        self.assertFalse(self.store.grant(permanent,"jobs","read"))

    def test_no_plaintext_value_names_or_bearer_in_sqlite(self):
        folder = "Fixture-long-record-scope"
        name = "Fixture-long-private-entry"
        secret = "Fixture-only-secret-value\x00☀️\n"
        label = "Fixture-only-grant-label"
        self.store.create_folder(folder)
        self.store.put(folder,name,secret)
        identifier,bearer = self.store.issue(folder,label,"read",1)
        self.assertEqual(self.store.get(folder,name),secret)
        self.assertEqual(self.store.names(folder),[name])
        self.assertEqual(self.store.tokens()[0]["label"],label)
        blob=(self.directory/"store.sqlite3").read_bytes()
        for value in (folder,name,secret,label,bearer):
            with self.subTest(value=value):self.assertNotIn(value.encode(),blob)
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            row=conn.execute("SELECT id,bearer_hash FROM tokens").fetchone()
        self.assertEqual(row,(identifier,hashlib.sha256(bearer.encode()).digest()))
        self.assertEqual((self.directory/"store.sqlite3").stat().st_mode & 0o777,0o600)
        self.assertEqual((self.directory/"master.key").stat().st_mode & 0o777,0o600)

    def test_nonce_changes_and_value_cannot_swap_entry_or_folder(self):
        self.store.create_folder("a")
        self.store.create_folder("b")
        self.store.put("a","s","same text")
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            first=conn.execute("SELECT value FROM entries").fetchone()[0]
        self.store.put("a","s","same text")
        self.store.put("b","s","other")
        self.store.put("a","other","other")
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            scope=self.store._folder_index("a")
            idx=self.store._entry_index(scope,"s")
            second=conn.execute("SELECT value FROM entries WHERE folder_idx=? AND idx=?",(scope,idx)).fetchone()[0]
            self.assertNotEqual(first[:12],second[:12])
            conn.execute("UPDATE entries SET value=? WHERE NOT (folder_idx=? AND idx=?)",(second,scope,idx))
        self.assertEqual(self.store.get("a","s"),"same text")
        for pair in (("a","other"),("b","s")):
            with self.subTest(pair=pair),self.assertRaisesRegex(ValueError,"authentication"):
                self.store.get(*pair)

    def test_one_multiple_or_all_exact_folders_and_future(self):
        for folder in ("Agents","Agents/special","Other","agents"):
            self.store.create_folder(folder)
        single_id,single=self.store.issue("Agents","single fixture","read",1)
        many_id,many=self.store.issue(["Other","Agents","Other"],"multi fixture","write",1)
        all_id,all_token=self.store.issue("*","global fixture","read_write",1)
        self.store.create_folder("Future")
        self.assertTrue(self.store.grant(single,"Agents","read"))
        for folder in ("Agents","Agents/special","Other"):
            self.assertTrue(self.store.grant(many,folder,"write"))
            self.assertFalse(self.store.grant(many,folder,"read"))
        for folder in ("agents","Future"):
            self.assertFalse(self.store.grant(many,folder,"write"))
        for folder in ("Agents","Agents/special","Other","agents","Future"):
            self.assertTrue(self.store.grant(all_token,folder,"read"))
            self.assertTrue(self.store.grant(all_token,folder,"write"))
        self.assertFalse(self.store.grant(all_token,"Missing","read"))
        self.assertFalse(self.store.grant(all_token,"*","read"))
        info={x["id"]:x for x in self.store.tokens()}
        self.assertEqual(info[single_id]["folder"],"Agents")
        self.assertEqual(info[single_id]["folders"],["Agents"])
        self.assertFalse(info[single_id]["all_folders"])
        self.assertEqual(info[many_id]["folders"],["Agents","Other"])
        self.assertFalse(info[many_id]["all_folders"])
        self.assertEqual(info[all_id]["folder"],"*")
        self.assertEqual(info[all_id]["folders"],[])
        self.assertTrue(info[all_id]["all_folders"])
        self.store.revoke(all_id)
        self.assertFalse(self.store.grant(all_token,"Future","read"))
        self.store.revoke(many_id)
        self.assertFalse(self.store.grant(many,"Agents","write"))
        self.assertFalse(self.store.grant(many,"Other","write"))

    def test_invalid_multiscope_never_creates_any_grant(self):
        self.store.create_folder("one")
        for blocked in ([],(),["*"],["one","*"],["one",""],["one","a/*"],None,{"folder":"one"},
                        ["one"]*129):
            with self.subTest(blocked=blocked),self.assertRaises(ValueError):
                self.store.issue(blocked,"fixture","read",1)
        with self.assertRaises(KeyError):
            self.store.issue(["one","not-yet-existent"],"fixture","read",1)
        self.assertEqual(self.store.tokens(),[])
        with self.assertRaises(ValueError):self.store.create_folder("*")

    def test_token_metadata_cannot_be_rewritten_without_key(self):
        self.store.create_folder("a")
        self.store.create_folder("b")
        token_id,bearer=self.store.issue("a","fixture","read",1)
        all_id,_=self.store.issue("*","fixture global","read_write",1)
        chosen="sas_"+"A"*43
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            original=conn.execute("SELECT scope FROM tokens WHERE id=?",(token_id,)).fetchone()[0]
            global_scope=conn.execute("SELECT scope FROM tokens WHERE id=?",(all_id,)).fetchone()[0]
            conn.execute("UPDATE tokens SET access='read_write',scope=? WHERE id=?",(global_scope,token_id))
        self.assertFalse(self.store.grant(bearer,"b","read"))
        self.assertFalse(self.store.grant(bearer,"b","write"))
        self.assertFalse(self.store.grant(bearer,"a","read"))
        with closing(sqlite3.connect(self.directory/"store.sqlite3")) as conn, conn:
            conn.execute("UPDATE tokens SET access='read',scope=?,bearer_hash=? WHERE id=?",
                         (original,hashlib.sha256(chosen.encode()).digest(),token_id))
        self.assertFalse(self.store.grant(chosen,"a","read"))
        with self.assertRaises(ValueError):
            self.store.tokens()

    def test_injected_key_is_not_persisted_and_other_keys_fail_closed(self):
        directory=self.root/"injected"
        key=b"x"*32
        injected=Store(directory,master_key=key)
        injected.create_folder("scope")
        injected.put("scope","secret","valid")
        self.assertFalse((directory/"master.key").exists())
        self.assertEqual(Store(directory,master_key=key).get("scope","secret"),"valid")
        with self.assertRaises(ValueError):Store(directory,master_key=b"z"*32)
        with self.assertRaises(ValueError):Store(directory)
        self.assertFalse((directory/"master.key").exists())

    def test_private_modes_and_symlinks_refused(self):
        other=self.root/"link-folder"
        other.symlink_to(self.directory,target_is_directory=True)
        with self.assertRaises(OSError):
            Store(other)
        self.directory.chmod(0o750)
        with self.assertRaises(ValueError):Store(self.directory)
        self.directory.chmod(0o700)
        key=self.directory/"master.key"
        key.chmod(0o644)
        with self.assertRaises(ValueError):Store(self.directory)
        key.chmod(0o600)
        key.rename(self.root/"backup")
        key.symlink_to(self.root/"backup")
        with self.assertRaises(OSError):Store(self.directory)
        key.unlink()
        (self.root/"backup").rename(key)
        database=self.directory/"store.sqlite3"
        database.rename(self.root/"original")
        database.symlink_to(self.root/"original")
        with self.assertRaises(OSError):Store(self.directory)

    def test_rejects_invalid_input_without_creating_data(self):
        for folder in ("","../outside","a//b","a/../b"," a","a/","a\0b"):
            with self.subTest(folder=folder),self.assertRaises(ValueError):
                self.store.create_folder(folder)
        self.assertEqual(self.store.folders(),[])
        with self.assertRaises(KeyError):self.store.names("missing")
        with self.assertRaises(KeyError):self.store.get("missing","entry")
        with self.assertRaises(KeyError):self.store.put("missing","entry","fixture")
        self.store.create_folder("scope")
        with self.assertRaises(ValueError):self.store.create_folder("scope")
        with self.assertRaises(ValueError):self.store.put("scope","entry","é"*32_769)
        with self.assertRaises(ValueError):self.store.issue("scope","fixture","admin",1)
        with self.assertRaises(ValueError):self.store.issue("scope","fixture","read",False)
        self.assertFalse(self.store.grant("raw-invalid","scope","read"))

    def test_concurrent_initialization_writes_are_safe(self):
        directory=self.root/"parallel"
        barrier=threading.Barrier(8)
        def worker(n):
            barrier.wait(timeout=5)
            db=Store(directory)
            path=f"folder-{n}"
            db.create_folder(path)
            db.put(path,"key",f"fixture-{n}")
            _,token=db.issue(path,"worker","read_write",1)
            return token
        with ThreadPoolExecutor(8) as pool:
            tokens=list(pool.map(worker,range(8)))
        db=Store(directory)
        self.assertEqual(len(db.folders()),8)
        self.assertEqual(len(db.tokens()),8)
        for i,token in enumerate(tokens):
            self.assertEqual(db.get(f"folder-{i}","key"),f"fixture-{i}")
            self.assertTrue(db.grant(token,f"folder-{i}","write"))
            self.assertFalse(db.grant(token,f"folder-{(i+1)%8}","read"))


if __name__=="__main__":
    unittest.main()


class SearchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name)/"vault", clock=lambda: 1850000000)
        for folder in ("Ai", "Ai/archive", "Mail", "Infra"):
            self.store.create_folder(folder)
        self.store.put("Ai", "Cloud Example", "synthetic-needle-value")
        self.store.put("Ai", "Cloud Example#note", "synthetic note text")
        self.store.put("Ai/archive", "old cloud key", "synthetic")
        self.store.put("Mail", "smtp", "synthetic")
        self.store.put("Infra", "dns", "synthetic")

    def test_operator_search_matches_names_case_insensitively_never_values(self):
        folders, items, more = self.store.search("CLOUD")
        self.assertEqual(folders, [])
        self.assertEqual(items, [("Ai", "Cloud Example"), ("Ai", "Cloud Example#note"),
                                 ("Ai/archive", "old cloud key")])
        self.assertFalse(more)
        self.assertEqual(self.store.search("needle"), ([], [], False))
        self.assertEqual(self.store.search("note text"), ([], [], False))
        self.assertEqual(self.store.search("ai")[0], ["Ai", "Ai/archive", "Mail"])
        self.assertEqual(self.store.search("archive/old")[1], [("Ai/archive", "old cloud key")])

    def test_query_bounds(self):
        for bad in ("", "   ", "x" * 129, "a\x00b", None, 3):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.search(bad)
        self.assertEqual(self.store.search("  smtp  ")[1], [("Mail", "smtp")])

    def test_limit_marks_truncation(self):
        for i in range(5):
            self.store.put("Infra", f"key-{i}", "synthetic")
        _, items, more = self.store.search("key", limit=3)
        self.assertEqual(len(items), 3)
        self.assertTrue(more)

    def test_tokens_see_only_readable_folders(self):
        reader_id, reader = self.store.issue(["Ai"], "reader", "read", 1)
        _, writer = self.store.issue(["Mail"], "writer", "write", 1)
        _, policy = self.store.issue_policy({"Ai/archive": "none"}, "read", "policy", 1)
        _, admin = self.store.issue_admin("admin", 1)
        self.assertEqual(self.store.search("cloud", bearer=reader)[1],
                         [("Ai", "Cloud Example"), ("Ai", "Cloud Example#note"), ("Ai/archive", "old cloud key")])
        self.assertEqual(self.store.search("i", bearer=reader)[0], ["Ai", "Ai/archive"])
        self.assertEqual(self.store.search("smtp", bearer=writer), ([], [], False))
        self.assertEqual(self.store.search("cloud", bearer=policy)[1],
                         [("Ai", "Cloud Example"), ("Ai", "Cloud Example#note")])
        self.assertEqual(self.store.search("cloud", bearer=admin), ([], [], False))
        self.assertEqual(self.store.search("a", bearer=admin)[0], ["Ai", "Ai/archive", "Infra", "Mail"])
        for bad in ("sas_" + "A" * 43, "not-a-token", ""):
            with self.subTest(bad=bad), self.assertRaises(PermissionError):
                self.store.search("cloud", bearer=bad)
        self.assertEqual(self.store.search("archive/old", bearer=reader)[1], [("Ai/archive", "old cloud key")])
        self.assertEqual(self.store.search("mail/", bearer=reader), ([], [], False))
        with self.assertRaises(PermissionError):
            self.store.search("", bearer="sas_" + "A" * 43)
        _, closed = self.store.issue_policy({"Ai": "read"}, None, "closed", 1)
        self.assertEqual(self.store.search("cloud", bearer=closed)[1],
                         [("Ai", "Cloud Example"), ("Ai", "Cloud Example#note"), ("Ai/archive", "old cloud key")])
        self.assertEqual(self.store.search("smtp", bearer=closed), ([], [], False))
        self.assertFalse(self.store.grant(writer, "Mail", "read"))
        self.assertTrue(self.store.grant(writer, "Mail", "write"))
        self.store.revoke(reader_id)
        with self.assertRaises(PermissionError):
            self.store.search("cloud", bearer=reader)

    def test_expired_token_and_unicode_forms(self):
        _, reader = self.store.issue(["Ai"], "reader", "read", 1)
        self.store.put("Ai", "caf\u00e9", "synthetic")
        self.assertEqual(self.store.search("CAFE\u0301")[1], [("Ai", "caf\u00e9")])
        self.store.clock = lambda: 1850000000 + 7200
        with self.assertRaises(PermissionError):
            self.store.search("cloud", bearer=reader)
