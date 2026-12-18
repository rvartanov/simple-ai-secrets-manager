"""Private SQLite state with AES-GCM envelopes and exact-folder bearer grants."""
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import struct
import time
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_DB = "store.sqlite3"
AUDIT_CAP = 4096
_KEY = "master.key"
_VERSION = 3
_MARKER = b"simple-ai-secrets-manager:store:v2"
_MAX_VALUE = 64 * 1024
_MIN_TTL, _MAX_TTL = 1, 720
_NEVER_EXPIRES = -1  # Authenticated sentinel; existing SQLite schema stays unchanged.
_MAX_SCOPE_FOLDERS, _MAX_SCOPE_BLOB = 128, 72_000
_TOKEN = re.compile(r"sas_[A-Za-z0-9_-]{43}", re.ASCII)
_ADMIN_TOKEN = re.compile(r"sasadm_[A-Za-z0-9_-]{43}", re.ASCII)
_TOKEN_ID = re.compile(r"[a-f0-9]{32}", re.ASCII)
_ACCESS = {"read":"read", "write":"write", "read_write":"read_write", "read-write":"read_write"}
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

_SCHEMA = (
    "CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), proof BLOB NOT NULL)",
    "CREATE TABLE folders (idx BLOB PRIMARY KEY NOT NULL, name BLOB NOT NULL)",
    """CREATE TABLE entries (
       folder_idx BLOB NOT NULL REFERENCES folders(idx),
       idx BLOB NOT NULL, name BLOB NOT NULL, value BLOB NOT NULL,
       PRIMARY KEY(folder_idx, idx))""",
    """CREATE TABLE tokens (
       id TEXT PRIMARY KEY NOT NULL, bearer_hash BLOB NOT NULL UNIQUE,
       scope BLOB NOT NULL, label BLOB NOT NULL,
       access TEXT NOT NULL CHECK(access IN ('read','write','read_write')),
       created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, auth BLOB NOT NULL)""",
)
_ADMIN_SCHEMA = _SCHEMA[-1].replace("CREATE TABLE tokens", "CREATE TABLE IF NOT EXISTS admin_tokens", 1)
_ACL_SCHEMA = _SCHEMA[-1].replace("CREATE TABLE tokens", "CREATE TABLE IF NOT EXISTS acl_tokens", 1)


def _covers(granted, folder):
    """A grant on a folder also holds for its subfolders (``granted/...``)."""
    return folder == granted or folder.startswith(granted + "/")


def _policy_access(scope, folder):
    """Per-folder policy: the most specific folder rule that covers the folder wins,
    otherwise the default."""
    best = None
    for name in scope["folders"]:
        if _covers(name, folder) and (best is None or len(name) > len(best)):
            best = name
    return scope["default"] if best is None else scope["folders"][best]


def _label(value, *, segments=False):
    if (not isinstance(value,str) or not 1 <= len(value) <= 128 or value != value.strip()
            or any(unicodedata.category(c).startswith("C") for c in value)):
        raise ValueError("Invalid name.")
    if segments and any(not part or part in (".","..") or part != part.strip() for part in value.split("/")):
        raise ValueError("Invalid namespace segment.")
    return value


def _private_file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise ValueError("State files must be private, regular, owner-only 0600 files.")
    return info


def _read_key(fd):
    key_fd = os.open(_KEY,_FILE,dir_fd=fd)
    with os.fdopen(key_fd,"rb") as file:
        _private_file(file.fileno())
        data = file.read(33)
    if len(data)!=32:
        raise ValueError("Invalid master key.")
    return data


def _publish_key(fd,temp):
    # Linux no-replace rename publishes a fully written inode without the
    # temporary hardlink count seen by another process during initialization.
    library = ctypes.CDLL(None,use_errno=True)
    rename = library.renameat2
    rename.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(fd,os.fsencode(temp),fd,os.fsencode(_KEY),1):
        err = ctypes.get_errno()
        if err == errno.EEXIST:
            return False
        raise OSError(err,os.strerror(err))
    return True


def _create_or_read_key(fd):
    try:
        return _read_key(fd)
    except FileNotFoundError:
        pass
    try:
        os.stat(_DB,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        # Another initializer may have completed between the two checks.
        try:
            return _read_key(fd)
        except FileNotFoundError:
            raise ValueError("Master key missing for the existing state; refusing to re-key.") from None
    data = secrets.token_bytes(32)
    temp = ".master-"+secrets.token_hex(16)
    file_fd = os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(file_fd,"wb") as file:
            os.fchmod(file.fileno(),0o600)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if _publish_key(fd,temp):
            temp = None
    finally:
        if temp is not None:
            os.unlink(temp,dir_fd=fd)
        os.fsync(fd)
    return _read_key(fd)


def _db_file(fd):
    try:
        out = os.open(_DB,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    except FileExistsError:
        out = os.open(_DB,_FILE,dir_fd=fd)
        try:
            _private_file(out)
        finally:
            os.close(out)
    else:
        try:
            os.fchmod(out,0o600)
            _private_file(out)
            os.fsync(out)
            os.fsync(fd)
        finally:
            os.close(out)


SEARCH_LIMIT = 200
_MAX_QUERY = 128


def search_query(value):
    """A search term: 1 to 128 characters, no control characters; compared case-insensitively."""
    if not isinstance(value,str):
        raise ValueError("Invalid search.")  # noqa: TRY004 - the API answers 400 for any bad input
    value = value.strip()
    if (not 1 <= len(value) <= _MAX_QUERY
            or any(unicodedata.category(c).startswith("C") for c in value)):
        raise ValueError("Invalid search.")
    return _fold(value)


def _fold(value):
    return unicodedata.normalize("NFC",value).casefold()


class DuplicateEntry(ValueError):
    pass


class InvalidChildLifetime(ValueError):
    pass


class Store:
    """One local vault, with an optionally injected 32-byte master key."""

    def __init__(self,data_dir,*,master_key=None,clock=None):
        self.data_dir = Path(data_dir).absolute()
        if len(self.data_dir.parts)<2 or ".." in self.data_dir.parts:
            raise ValueError("Invalid state directory.")
        self.clock = time.time if clock is None else clock
        with self._directory(create=True) as fd:
            if master_key is None:
                master_key = _create_or_read_key(fd)
            if type(master_key) is not bytes or len(master_key)!=32:
                raise ValueError("Master key must consist of exactly 32 bytes.")
            _db_file(fd)
        self._encryption = AESGCM(hmac.digest(master_key,b"secrets-service:v2:envelope-key","sha256"))
        self._index = hmac.digest(master_key,b"secrets-service:v2:index-key","sha256")
        self._auth = hmac.digest(master_key,b"secrets-service:v2:token-auth-key","sha256")
        self._initialize()

    @contextmanager
    def _directory(self,*,create=False):
        parts = self.data_dir.parts
        fd = os.open(self.data_dir.anchor,_DIR)
        try:
            for component in parts[1:]:
                try:
                    child = os.open(component,_DIR,dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    try:
                        os.mkdir(component,0o700,dir_fd=fd)
                    except FileExistsError:
                        pass
                    else:
                        os.fsync(fd)
                    child = os.open(component,_DIR,dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("State directory must be an owner-only 0700 directory.")
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _connection(self,*,write=False):
        with self._directory() as fd:
            # SQLite may create rollback sidecars. It is intentionally confined
            # to the verified owner-only directory; no shared-writable state.
            probe = os.open(_DB,_FILE,dir_fd=fd)
            try:
                _private_file(probe)
            finally:
                os.close(probe)
            conn = sqlite3.connect(f"file:/proc/self/fd/{fd}/{_DB}?mode=rw",uri=True,
                                   timeout=8,isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA trusted_schema=OFF")
                conn.execute("PRAGMA temp_store=MEMORY")
                if write:
                    conn.execute("BEGIN IMMEDIATE")
                yield conn
                if write:
                    conn.commit()
            finally:
                conn.close()

    def _blob(self,kind,scope,raw):
        aad = _MARKER+b":aad:"+kind+b":"+scope
        nonce = secrets.token_bytes(12)
        return nonce+self._encryption.encrypt(nonce,raw,aad)

    def _open(self,kind,scope,blob):
        aad = _MARKER+b":aad:"+kind+b":"+scope
        try:
            return self._encryption.decrypt(blob[:12],blob[12:],aad)
        except (InvalidTag,ValueError):
            raise ValueError("Stored credential failed authentication.") from None

    def _initialize(self):
        with self._connection(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                tables = conn.execute("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchone()[0]
                if tables:
                    raise ValueError("Unrecognized database; refusing initialization.")
                for ddl in _SCHEMA:
                    conn.execute(ddl)
                conn.execute("INSERT INTO settings (id,proof) VALUES (1,?)",(self._blob(b"key-proof",b"",_MARKER),))
            elif version not in (2, _VERSION):
                raise ValueError("Unsupported database version.")
            else:
                row = conn.execute("SELECT proof FROM settings WHERE id=1").fetchone()
                if not row or self._open(b"key-proof",b"",row[0]) != _MARKER:
                    raise ValueError("Invalid database key proof.")
            conn.execute(_ADMIN_SCHEMA)
            conn.execute(_ACL_SCHEMA)
            if version < 3:
                for table in ("tokens", "acl_tokens"):
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN issuer TEXT REFERENCES admin_tokens(id)")
                    conn.execute(f"CREATE INDEX {table}_issuer ON {table}(issuer)")
                conn.execute("CREATE TABLE audit (recorded_at INTEGER NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL)")
                conn.execute(f"PRAGMA user_version={_VERSION}")

            # Pay for a count once, including upgrades with gaps in their rowids.
            conn.execute("DELETE FROM audit WHERE rowid <= (SELECT rowid FROM audit "
                         "ORDER BY rowid DESC LIMIT 1 OFFSET ?)", (AUDIT_CAP,))
            count, last = conn.execute("SELECT COUNT(*), COALESCE(MAX(rowid),0) FROM audit").fetchone()
            self._audit_full_at = last + AUDIT_CAP - count

    def _audit(self, conn, action, actor):
        row = conn.execute("INSERT INTO audit VALUES (?,?,?)", (int(self.clock()), action, actor))
        if row.lastrowid > self._audit_full_at:
            conn.execute("DELETE FROM audit WHERE rowid=(SELECT MIN(rowid) FROM audit)")

    def _folder_name(self,name):
        name = _label(name,segments=True)
        if "*" in name.split("/"):
            raise ValueError("Wildcard is reserved for an explicit all-folders grant.")
        return name

    def _folder_index(self,name):
        return hmac.digest(self._index,b"folder:"+self._folder_name(name).encode("utf-8"),"sha256")

    def _entry_index(self,folder,name):
        return hmac.digest(self._index,b"entry:"+folder+_label(name,segments=True).encode("utf-8"),"sha256")

    def _existing(self,conn,index):
        if not conn.execute("SELECT 1 FROM folders WHERE idx=?",(index,)).fetchone():
            raise KeyError("Folder not found.")

    def folders(self):
        with self._connection() as conn:
            return sorted(self._open(b"folder-name",r["idx"],r["name"]).decode("utf-8")
                          for r in conn.execute("SELECT idx,name FROM folders"))

    def create_folder(self,name):
        idx = self._folder_index(name)
        with self._connection(write=True) as conn:
            try:
                conn.execute("INSERT INTO folders (idx,name) VALUES (?,?)",
                             (idx,self._blob(b"folder-name",idx,name.encode("utf-8"))))
            except sqlite3.IntegrityError:
                raise ValueError("Folder already exists.") from None

    def names(self,folder):
        scope = self._folder_index(folder)
        with self._connection() as conn:
            self._existing(conn,scope)
            return sorted(self._open(b"entry-name",scope+r["idx"],r["name"]).decode("utf-8")
                          for r in conn.execute("SELECT idx,name FROM entries WHERE folder_idx=?",(scope,)))

    def put(self,folder,name,value,*,create_only=False,human_edit=False):
        scope = self._folder_index(folder)
        idx = self._entry_index(scope,name)
        if not isinstance(value,str) or len(value)>_MAX_VALUE:
            raise ValueError("Invalid or oversized secret value.")
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Secret value must be valid UTF-8.") from None
        if len(raw)>_MAX_VALUE:
            raise ValueError("Secret value exceeds the byte limit.")
        with self._connection(write=True) as conn:
            self._existing(conn,scope)
            conflict = ("DO NOTHING" if create_only else
                        "DO UPDATE SET name=excluded.name,value=excluded.value")
            result = conn.execute(f"""INSERT INTO entries (folder_idx,idx,name,value) VALUES (?,?,?,?)
                                  ON CONFLICT(folder_idx,idx) {conflict}""",
                                  (scope,idx,self._blob(b"entry-name",scope+idx,name.encode("utf-8")),
                                   self._blob(b"entry-value",scope+idx,raw)))
            if not result.rowcount:
                raise DuplicateEntry("Name already exists.")
            if human_edit or create_only:
                self._audit(conn, "secret.edit" if human_edit else "secret.create", "human")

    def get(self,folder,name,*,human_reveal=False):
        scope = self._folder_index(folder)
        idx = self._entry_index(scope,name)
        with self._connection(write=human_reveal) as conn:
            self._existing(conn,scope)
            row = conn.execute("SELECT value FROM entries WHERE folder_idx=? AND idx=?",(scope,idx)).fetchone()
            if not row:
                raise KeyError("Secret not found.")
            if human_reveal:
                self._audit(conn, "secret.reveal", "human")
            return self._open(b"entry-value",scope+idx,row["value"]).decode("utf-8")

    def _scope(self,folder):
        if isinstance(folder,str):
            if folder == "*":
                return "*"
            folder = [folder]
        if not isinstance(folder,(list,tuple)) or not 1 <= len(folder) <= _MAX_SCOPE_FOLDERS:
            raise ValueError("Select one or more exact folders, or choose all folders explicitly.")
        return sorted({self._folder_name(name) for name in folder})

    def _encode_scope(self,scope):
        return json.dumps(scope,ensure_ascii=False,separators=(",",":"),sort_keys=True).encode("utf-8")

    def _opened_scope(self,row,*,acl=False):
        key = row["id"].encode("ascii")
        raw = self._open(b"token-scope",key,row["scope"])
        try:
            value = json.loads(raw)
            if acl:
                if not isinstance(value,dict) or set(value)!={"default","folders"}: raise ValueError()
                scope = self._policy(value["folders"],value["default"])
            else:
                scope = self._scope(value)
            if self._encode_scope(scope) != raw:
                raise ValueError
        except (ValueError,TypeError):
            raise ValueError("Invalid stored token scope.") from None
        return scope

    def _token_auth(self,token_id,digest,scope,access,created,expires,revoked,*,admin=False,acl=False,issuer=None):
        # Authentication covers the entire encrypted canonical scope and the
        # exact bearer hash/rights/timing. It is not a token issuance oracle.
        packed = struct.pack("!Iqq?q",len(scope),created,expires,revoked is not None,revoked or 0)
        domain = b":admin-token:" if admin else b":acl-token:" if acl else b":token:"
        if issuer is not None:
            domain += b"issuer:" + issuer.encode("ascii") + b":"
        return hmac.digest(self._auth,_MARKER+domain+token_id.encode("ascii")+digest
                           +packed+scope+access.encode("ascii"),"sha256")

    def _token_valid(self,row,*,admin=False,acl=False):
        try:
            if (not _TOKEN_ID.fullmatch(row["id"]) or not isinstance(row["bearer_hash"],bytes)
                    or len(row["bearer_hash"])!=32 or not isinstance(row["scope"],bytes)
                    or not 28 <= len(row["scope"]) <= _MAX_SCOPE_BLOB
                    or row["access"] not in ("read","write","read_write")):
                return False
            expected = self._token_auth(row["id"],row["bearer_hash"],row["scope"],row["access"],
                                        row["created_at"],row["expires_at"],row["revoked_at"],admin=admin,acl=acl,
                                        issuer=None if admin else row["issuer"])
            return hmac.compare_digest(expected,row["auth"])
        except (TypeError,ValueError,AttributeError,struct.error):
            return False

    def issue(self,folder,label,access,ttl_hours,*,manager=None):
        return self._issue(folder,label,access,ttl_hours,manager=manager)

    def issue_admin(self,label,ttl_hours):
        return self._issue("*",label,"write",ttl_hours,admin=True)

    def _policy(self,permissions,default):
        if (not isinstance(permissions,dict) or not 1<=len(permissions)<=_MAX_SCOPE_FOLDERS
                or default not in (None,"read","write","read_write")):
            raise ValueError("Invalid folder permissions.")
        rules = {}
        for folder, access in permissions.items():
            name = self._folder_name(folder)
            if not isinstance(access,str) or access not in ("read","write","read_write","none"):
                raise ValueError("Invalid folder permission.")
            if access=="none" and default is None:
                raise ValueError("A deny override requires a default.")
            rules[name]=access
        return {"default":default,"folders":rules}

    def issue_policy(self,permissions,default,label,ttl_hours,*,manager=None):
        return self._issue(self._policy(permissions,default),label,"read",ttl_hours,acl=True,manager=manager)

    def _issue(self,folder,label,access,ttl_hours,*,admin=False,acl=False,manager=None):
        scope = folder if acl else self._scope(folder)
        _label(label)
        if not isinstance(access,str) or access not in _ACCESS:
            raise ValueError("Invalid token access.")
        if manager is not None and (type(ttl_hours) is not int or not _MIN_TTL <= ttl_hours <= _MAX_TTL):
            raise InvalidChildLifetime()
        if ttl_hours is not None and (type(ttl_hours) is not int or not _MIN_TTL <= ttl_hours <= _MAX_TTL):
            raise ValueError("Token expiry must be between 1 and 720 hours.")
        token_id = secrets.token_hex(16)
        token = ("sasadm_" if admin else "sas_")+secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        access = _ACCESS[access]
        key = token_id.encode("ascii")
        sealed = self._blob(b"token-scope",key,self._encode_scope(scope))
        with self._connection(write=True) as conn:
            now = int(self.clock())
            expires = _NEVER_EXPIRES if ttl_hours is None else now+ttl_hours*3600
            issuer = None
            if manager is not None:
                parent = self._manager(conn, manager, now)
                if parent is None:
                    raise PermissionError()
                issuer = parent["id"]
                if parent["expires_at"] != _NEVER_EXPIRES:
                    expires = min(expires, parent["expires_at"])
            if scope != "*":
                for folder_name in (scope["folders"] if acl else scope):
                    self._existing(conn,self._folder_index(folder_name))
            table = "admin_tokens" if admin else "acl_tokens" if acl else "tokens"
            conn.execute(f"""INSERT INTO {table}
                         (id,bearer_hash,scope,label,access,created_at,expires_at,auth)
                         VALUES (?,?,?,?,?,?,?,?)""",
                         (token_id,digest,sealed,self._blob(b"token-label",key,label.encode("utf-8")),
                          access,now,expires,self._token_auth(token_id,digest,sealed,access,now,expires,None,admin=admin,acl=acl,issuer=issuer)))
            if issuer:
                conn.execute(f"UPDATE {table} SET issuer=? WHERE id=?", (issuer,token_id))
            self._audit(conn, "admin.issue" if admin else "grant.issue", "manager" if issuer else "human")
        return token_id,token

    def tokens(self,*,admin=False):
        sources = (("admin_tokens",False),) if admin else (("tokens",False),("acl_tokens",True))
        with self._connection() as conn:
            result = []
            for table,acl in sources:
                for row in conn.execute(f"SELECT * FROM {table} ORDER BY created_at DESC,id"):
                    if not self._token_valid(row,admin=admin,acl=acl):
                        raise ValueError("Invalid stored token authorization.")
                    scope = self._opened_scope(row,acl=acl)
                    folders = list(scope["folders"]) if acl else ([] if scope=="*" else scope)
                    all_folders = scope["default"] is not None if acl else scope=="*"
                    data = {"id":row["id"],"kind":"admin" if admin else "agent",
                            "folder":"*" if all_folders else ", ".join(folders),
                            "folders":folders,"all_folders":all_folders,
                            "label":self._open(b"token-label",row["id"].encode("ascii"),row["label"]).decode("utf-8"),
                            "access":"per_folder" if acl else row["access"],"created_at":row["created_at"],
                            "expires_at":None if row["expires_at"] == _NEVER_EXPIRES else row["expires_at"],
                            "never_expires":row["expires_at"] == _NEVER_EXPIRES, "revoked_at":row["revoked_at"],
                            "revoked":row["revoked_at"] is not None}
                    if acl:
                        data.update(permissions=scope["folders"],default_access=scope["default"])
                    result.append(data)
            return sorted(result,key=lambda r:(-r["created_at"],r["id"]))

    def revoke(self,token_id,*,admin=False,manager=None):
        if not isinstance(token_id,str) or not _TOKEN_ID.fullmatch(token_id):
            raise ValueError("Invalid token ID.")
        sources = (("admin_tokens",False),) if admin else (("tokens",False),("acl_tokens",True))
        with self._connection(write=True) as conn:
            now = int(self.clock())
            if manager is not None and self._manager(conn,manager,now) is None:
                raise PermissionError()
            for table,acl in sources:
                row = conn.execute(f"SELECT * FROM {table} WHERE id=?",(token_id,)).fetchone()
                if row is None:
                    continue
                self._revoke_row(conn,table,row,now,admin=admin,acl=acl)
                if admin:
                    for child_table,policy in (("tokens",False),("acl_tokens",True)):
                        children = conn.execute(f"SELECT * FROM {child_table} WHERE issuer=? AND revoked_at IS NULL",
                                                (token_id,)).fetchall()
                        for child in children:
                            self._revoke_row(conn,child_table,child,now,acl=policy)
                self._audit(conn, "admin.revoke" if admin else "grant.revoke", "manager" if manager else "human")
                return
            raise KeyError("Token not found.")

    def _revoke_row(self,conn,table,row,now,*,admin=False,acl=False):
        if not self._token_valid(row,admin=admin,acl=acl):
            raise ValueError("Invalid stored token authorization.")
        if row["revoked_at"] is None:
            proof = self._token_auth(row["id"],row["bearer_hash"],row["scope"],row["access"],
                                     row["created_at"],row["expires_at"],now,admin=admin,acl=acl,
                                     issuer=None if admin else row["issuer"])
            conn.execute(f"UPDATE {table} SET revoked_at=?,auth=? WHERE id=?", (now,proof,row["id"]))

    def _manager(self,conn,bearer,now):
        if not isinstance(bearer,str) or not _ADMIN_TOKEN.fullmatch(bearer):
            return None
        digest = hashlib.sha256(bearer.encode("ascii")).digest()
        row = conn.execute("""SELECT * FROM admin_tokens WHERE bearer_hash=?
                           AND (expires_at=? OR expires_at>?) AND revoked_at IS NULL""",
                           (digest,_NEVER_EXPIRES,now)).fetchone()
        return row if row and self._token_valid(row,admin=True) else None

    def can_manage_tokens(self,bearer):
        with self._connection() as conn:
            return self._manager(conn,bearer,int(self.clock())) is not None

    def can_create_folder(self,bearer,name):
        """An admin token may create any folder. An agent token may create a subfolder
        (``parent/child``) of an existing folder it can write to."""
        try:
            name = self._folder_name(name)
        except ValueError:
            return False
        if self.can_manage_tokens(bearer):
            return True
        parent, sep, _ = name.rpartition("/")
        return bool(sep) and self.grant(bearer,parent,"write")

    def _agent_access(self,conn,bearer):
        """The rights function of a live, authentic agent token, or ``None``."""
        if not isinstance(bearer,str) or not _TOKEN.fullmatch(bearer):
            return None
        digest = hashlib.sha256(bearer.encode("ascii")).digest()
        for table,acl in (("tokens",False),("acl_tokens",True)):
            row = conn.execute(f"""SELECT * FROM {table} WHERE bearer_hash=?
                               AND (expires_at=? OR expires_at>?) AND revoked_at IS NULL""",
                               (digest,_NEVER_EXPIRES,int(self.clock()))).fetchone()
            if not row:
                continue
            if not self._token_valid(row,acl=acl):
                return None
            try:
                scope = self._opened_scope(row,acl=acl)
            except ValueError:
                return None
            if acl:
                return lambda folder: _policy_access(scope,folder)
            access = row["access"]
            return lambda folder: access if scope=="*" or any(_covers(g,folder) for g in scope) else None
        return None

    def grant(self,bearer,folder,required):
        if required not in ("read","write"):
            return False
        try:
            idx = self._folder_index(folder)
        except ValueError:
            return False
        with self._connection() as conn:
            rights = self._agent_access(conn,bearer)
            if rights is None or rights(folder) not in ("read_write",required):
                return False
            try:
                self._existing(conn,idx)
            except KeyError:
                return False
            return True

    def search(self,query,*,bearer=None,limit=SEARCH_LIMIT):
        """Case-insensitive substring search over folder and item names, never values.

        Without ``bearer`` (the signed-in operator) every folder counts. With an agent
        token only folders it may read count; with an admin token only folder names
        match. An item matches on its name, or on ``folder/name`` when the query holds a
        slash. Names are decrypted in memory for this call only. Returns
        ``(folders, items, truncated)``: matching folder names and ``(folder, name)`` pairs.
        """
        with self._connection() as conn:
            # Authenticate before any work on the query or the names.
            rights, items_allowed = None, True
            if bearer is not None:
                if self._manager(conn,bearer,int(self.clock())) is not None:
                    items_allowed = False
                else:
                    rights = self._agent_access(conn,bearer)
                    if rights is None:
                        raise PermissionError()
            needle = search_query(query)
            visible = [(r["idx"],name) for r in conn.execute("SELECT idx,name FROM folders")
                       if (name := self._open(b"folder-name",r["idx"],r["name"]).decode("utf-8"))
                       and (rights is None or rights(name) in ("read","read_write"))]
            folders = sorted(name for _,name in visible if needle in _fold(name))
            items = []
            if items_allowed:
                for idx,folder in visible:
                    for r in conn.execute("SELECT idx,name FROM entries WHERE folder_idx=?",(idx,)):
                        name = self._open(b"entry-name",idx+r["idx"],r["name"]).decode("utf-8")
                        path = f"{folder}/{name}" if "/" in needle else name
                        if needle in _fold(path):
                            items.append((folder,name))
            items.sort(key=lambda pair:(pair[0].casefold(),pair[1].casefold(),pair))
            return folders[:limit], items[:limit], len(folders)>limit or len(items)>limit
