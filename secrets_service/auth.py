"""The human login. Passwords and session tokens are never stored in clear."""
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


class Human:
    def __init__(self,directory:Path):
        self.directory=directory
        private_dir(directory)
        self.file=directory/"admin.json"
        self.sessions={}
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

    def start(self,name,password,source,now=None):
        now=time.monotonic() if now is None else now
        with self.lock:
            self.clean(now)
            times=self.attempts.setdefault(source,[])
            if len(times)>=6 or len(self.sessions)>=80:
                return None
            if len(name)>48 or len(password)>240:
                times.append(now)
                return None
            obj=self.state()
            correct_name=hmac.compare_digest(obj["name"].encode(),name.encode())
            guess=derive(password,bytes.fromhex(obj["salt"]))
            if not (hmac.compare_digest(guess,bytes.fromhex(obj["digest"])) and correct_name):
                times.append(now)
                return None
            self.attempts.pop(source,None)
            token=secrets.token_urlsafe(32)
            self.sessions[token]=[now+4*3600,obj["salt"],secrets.token_urlsafe(32)]
            return token

    def clean(self,now):
        self.sessions={k:v for k,v in self.sessions.items() if v[0]>now}
        self.attempts={ip:[t for t in a if t>now-180] for ip,a in self.attempts.items() if a and a[-1]>now-180}

    def csrf(self,session,consume=None):
        if not session or not SESSION.fullmatch(session):return None
        with self.lock:
            self.clean(time.monotonic())
            data=self.sessions.get(session)
            if data is None or data[1]!=self.state()["salt"]:return None
            if consume is not None:
                if not hmac.compare_digest(consume.encode(),data[2].encode()):return None
                data[2]=secrets.token_urlsafe(32)
            return data[2]

    def logout(self,session):
        with self.lock:
            self.sessions.pop(session,None)
