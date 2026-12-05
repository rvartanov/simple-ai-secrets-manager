"""The human login. Passwords and session tokens are never stored in clear."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time

NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\Z")
SESSION=re.compile(r"[A-Za-z0-9_-]{43}\Z")


def private_dir(directory):
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=directory.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():
        raise ValueError("De gegevensmap moet privé en van deze gebruiker zijn.")


def read_private(path,limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        m=os.fstat(f.fileno())
        if not (stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode) in (0o400,0o600) and m.st_size<=limit):
            raise OSError("Untrusted admin file")
        data=f.read(limit+1)
        if len(data)>limit: raise OSError("Oversize")
        return data


def derive(password,salt):
    return hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1,maxmem=40*1024*1024,dklen=32)


@dataclass
class Session:
    started_at: float
    verified_at: float
    salt: str
    csrf: str
    origin: str
    peer: str


class Human:
    def __init__(self,directory:Path):
        self.directory=directory
        private_dir(directory)
        self.file=directory/"admin.json"
        self.sessions={}
        self.reveals=[]
        self.attempts={}
        self.lock=threading.RLock()

    def initialize(self,name,password,replace=False):
        if not isinstance(name,str) or not NAME.fullmatch(name) or not 16<=len(password)<=240:
            raise ValueError("Gebruik 1–48 letters/cijfers voor de naam en minstens 16 tekens voor het wachtwoord.")
        salt=secrets.token_bytes(16)
        obj=dict(name=name,salt=salt.hex(),digest=derive(password,salt).hex())
        fd,temp=tempfile.mkstemp(prefix=".admin-",dir=self.directory)
        try:
            with os.fdopen(fd,"w") as f:
                json.dump(obj,f);f.flush();os.fsync(f.fileno())
            if replace:
                read_private(self.file,4096)
                os.replace(temp,self.file)
            else:
                os.link(temp,self.file,follow_symlinks=False)
        finally:
            if os.path.exists(temp):os.unlink(temp)

    def state(self):
        obj=json.loads(read_private(self.file,4096))
        if not NAME.fullmatch(obj["name"]) or len(bytes.fromhex(obj["salt"]))!=16 or len(bytes.fromhex(obj["digest"]))!=32:
            raise ValueError("Admin setup is invalid")
        return obj

    def _verify(self,obj,password,source,now,name=None):
        times = self.attempts.setdefault(source,[])
        if len(times) >= 6:
            return False
        if len(password) <= 240 and (name is None or len(name) <= 48):
            guess = derive(password,bytes.fromhex(obj["salt"]))
            valid_name = name is None or hmac.compare_digest(obj["name"].encode(),name.encode())
            if hmac.compare_digest(guess,bytes.fromhex(obj["digest"])) and valid_name:
                self.attempts.pop(source,None)
                return True
        times.append(now)
        return False

    def recheck(self,session,password,*,origin,peer):
        with self.lock:
            now = time.monotonic()
            self.clean(now)
            data = self.sessions.get(session)
            if data is None or (data.origin,data.peer) != (origin,peer):
                return False
            obj = self.state()
            if data.salt != obj["salt"] or not self._verify(obj,password,peer,now):
                return False
            data.verified_at = now
            return True

    def start(self,name,password,source,*,origin,now=None,previous=""):
        now=time.monotonic() if now is None else now
        with self.lock:
            self.clean(now)
            old = self.sessions.get(previous)
            replace = old is not None and (old.origin,old.peer) == (origin,source)
            if len(self.sessions)>=80 and not replace:
                return None
            obj=self.state()
            if not self._verify(obj,password,source,now,name):
                return None
            if replace:
                del self.sessions[previous]
            token=secrets.token_urlsafe(32)
            self.sessions[token]=Session(now,now,obj["salt"],secrets.token_urlsafe(32),origin,source)
            return token

    def clean(self,now):
        self.sessions={k:v for k,v in self.sessions.items() if v.started_at+4*3600>now}
        self.attempts={ip:[t for t in a if t>now-180] for ip,a in self.attempts.items() if a and a[-1]>now-180}

    def csrf(self,session,*,origin,peer,consume=None):
        if not session or not SESSION.fullmatch(session):return None
        with self.lock:
            self.clean(time.monotonic())
            data=self.sessions.get(session)
            if data is None or (data.origin,data.peer)!=(origin,peer) or data.salt!=self.state()["salt"]:return None
            if consume is not None:
                if not hmac.compare_digest(consume.encode(),data.csrf.encode()):return None
                data.csrf=secrets.token_urlsafe(32)
            return data.csrf

    def editor_status(self,session,*,origin,peer,reveal):
        with self.lock:
            data = self.sessions.get(session)
            now = time.monotonic()
            if (data is None or (data.origin,data.peer)!=(origin,peer)
                    or now >= data.verified_at + 300):
                return 401
            if reveal:
                self.reveals = [stamp for stamp in self.reveals if stamp > now-60]
                if len(self.reveals) >= 12:
                    return 429
                self.reveals.append(now)
            return 200

    def logout(self,session):
        with self.lock:
            self.sessions.pop(session,None)
