"""PBFT-style single-slot reference engine with durable votes and view changes.

Authenticated fixed membership n=3f+1. Transport, state machine application,
timers and state transfer are deliberately external. Not a verified protocol.
"""
import sqlite3
from .canonical import dumps,loads
from .crypto import sha384,verify_signature,PUBLIC_KEY_BYTES
from .advanced_security import message

class Committee:
    def __init__(self,members,ledger_id,height):
        self.members=dict(members); self.names=sorted(self.members)
        n=len(self.names)
        if n<4 or (n-1)%3 or len(set(self.members.values()))!=n or any(len(k)!=PUBLIC_KEY_BYTES for k in self.members.values()):
            raise ValueError("committee must contain 3f+1 distinct ML-DSA keys")
        if not ledger_id or type(height) is not int or height<1:
            raise ValueError("invalid instance")
        self.q=2*((n-1)//3)+1
        self.instance=sha384(dumps({"ledger":ledger_id,"height":height,"members":self.members}))

    def leader(self,view):return self.names[view%len(self.names)]

    def body(self,kind,view,value):
        if type(view) is not int or view<0:
            raise ValueError("invalid view")
        return {"instance":self.instance,"kind":kind,"view":view,"value":value}

    def signed(self,signer,name,body):
        if self.members.get(name)!=signer.public_bytes:raise ValueError("wrong identity")
        return {"name":name,"body":body,"signature":signer.sign(message("bft",body))}

    def verify(self,envelope,kind,view):
        b=envelope["body"];name=envelope["name"]
        return (b==self.body(kind,view,b["value"]) and name in self.members
                and verify_signature(self.members[name],envelope["signature"],message("bft",b)))

    def certificate(self,votes,kind,view,digest):
        if not isinstance(digest,bytes) or len(digest)!=48:raise ValueError("invalid value digest")
        if len(votes)>len(self.names):raise ValueError("oversized certificate")
        names=set()
        for v in votes:
            if not self.verify(v,kind,view) or v["body"]["value"]!=digest or v["name"] in names:
                raise ValueError("invalid or duplicate vote")
            names.add(v["name"])
        if len(names)<self.q:raise ValueError("insufficient quorum")
        return True

    def prepared(self,proof):
        if proof is None:return None
        v=proof["view"];d=proof["digest"]
        self.certificate(proof["votes"],"prepare",v,d)
        return v,d

    def choose(self,changes,view):
        if view==0:
            if changes:raise ValueError("unexpected genesis view evidence")
            return None
        if not self.q<=len(changes)<=len(self.names):raise ValueError("invalid view-change quorum")
        names=set();highest=None
        for e in changes:
            if not self.verify(e,"view-change",view) or e["name"] in names:
                raise ValueError("invalid view-change vote")
            names.add(e["name"])
            p=self.prepared(e["body"]["value"])
            if p is not None:
                if p[0]>=view:raise ValueError("future prepared certificate")
                if highest is None or p[0]>highest[0]:highest=p
                elif p[0]==highest[0] and p[1]!=highest[1]:raise ValueError("conflicting prepared certificates")
        return None if highest is None else highest[1]

class Replica:
    def __init__(self,path,committee,name,signer,validate):
        self.path=str(path);self.c=committee;self.name=name;self.signer=signer;self.validate=validate
        if committee.members.get(name)!=signer.public_bytes:raise ValueError("wrong signer")
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS bft_state(instance BLOB PRIMARY KEY,view INTEGER NOT NULL,prepared BLOB,decision BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS bft_votes(instance BLOB,kind TEXT,view INTEGER,body BLOB,PRIMARY KEY(instance,kind,view))")
            db.execute("INSERT OR IGNORE INTO bft_state VALUES(?,0,NULL,NULL)",(self.c.instance,))

    def _db(self):
        db=sqlite3.connect(self.path);db.execute("PRAGMA synchronous=FULL");db.execute("BEGIN IMMEDIATE");return db

    def _state(self,db):
        return db.execute("SELECT view,prepared,decision FROM bft_state WHERE instance=?",(self.c.instance,)).fetchone()

    def _vote(self,db,kind,view,value):
        b=self.c.body(kind,view,value);raw=dumps(b)
        row=db.execute("SELECT body FROM bft_votes WHERE instance=? AND kind=? AND view=?",(self.c.instance,kind,view)).fetchone()
        if row and row[0]!=raw:raise ValueError("durable equivocation refused")
        db.execute("INSERT OR IGNORE INTO bft_votes VALUES(?,?,?,?)",(self.c.instance,kind,view,raw))
        return b

    def _sign(self,body):return self.c.signed(self.signer,self.name,body)

    def change_view(self,target):
        with self._db() as db:
            view,prepared,decision=self._state(db)
            if decision is not None:raise ValueError("already decided")
            if target<view or target<1:raise ValueError("stale view")
            prior=db.execute("SELECT body FROM bft_votes WHERE instance=? AND kind='view-change' AND view=?",(self.c.instance,target)).fetchone()
            if prior: b=loads(prior[0])
            else:
                if target==view:raise ValueError("already entered view")
                b=self._vote(db,"view-change",target,loads(prepared) if prepared else None)
                db.execute("UPDATE bft_state SET view=? WHERE instance=?",(target,self.c.instance))
        return self._sign(b)

    def propose(self,view,value,changes):
        if self.c.leader(view)!=self.name:raise ValueError("not leader")
        d=sha384(value);required=self.c.choose(changes,view)
        if required is not None and required!=d:raise ValueError("must carry highest prepared value")
        if not self.validate(value):raise ValueError("invalid candidate")
        with self._db() as db:
            v,_,decision=self._state(db)
            if view<v or decision is not None:raise ValueError("stale or decided")
            b=self._vote(db,"proposal",view,{"value":value,"changes":changes})
            db.execute("UPDATE bft_state SET view=? WHERE instance=?",(view,self.c.instance))
        return self._sign(b)

    def prepare(self,proposal):
        view=proposal["body"]["view"];p=proposal["body"]["value"];value=p["value"];d=sha384(value)
        if proposal["name"]!=self.c.leader(view) or not self.c.verify(proposal,"proposal",view):
            raise ValueError("invalid leader proposal")
        required=self.c.choose(p["changes"],view)
        if (required is not None and required!=d) or not self.validate(value):
            raise ValueError("invalid new-view value")
        with self._db() as db:
            v,_,decision=self._state(db)
            if view<v or decision is not None:raise ValueError("stale or decided")
            b=self._vote(db,"prepare",view,d)
            db.execute("UPDATE bft_state SET view=? WHERE instance=?",(view,self.c.instance))
        return self._sign(b)

    def commit(self,view,digest,prepares):
        self.c.certificate(prepares,"prepare",view,digest)
        with self._db() as db:
            v,prepared,decision=self._state(db)
            if v!=view or decision is not None:raise ValueError("stale or decided")
            own=db.execute("SELECT body FROM bft_votes WHERE instance=? AND kind='prepare' AND view=?",(self.c.instance,view)).fetchone()
            if not own or loads(own[0])["value"]!=digest:raise ValueError("candidate not locally prepared")
            if prepared and loads(prepared)["view"]>view:raise ValueError("prepared view regression")
            b=self._vote(db,"commit",view,digest)
            db.execute("UPDATE bft_state SET prepared=? WHERE instance=?",(dumps({"view":view,"digest":digest,"votes":prepares}),self.c.instance))
        return self._sign(b)

    def decide(self,view,value,commits):
        d=sha384(value);self.c.certificate(commits,"commit",view,d)
        if not self.validate(value):raise ValueError("invalid committed value")
        with self._db() as db:
            _,_,old=self._state(db)
            if old and loads(old)["digest"]!=d:raise ValueError("conflicting decision")
            if not old:db.execute("UPDATE bft_state SET decision=? WHERE instance=?",(dumps({"view":view,"digest":d,"value":value,"votes":commits}),self.c.instance))
        return d

def timeout_seconds(view,base=1.0,cap=300.0):
    """Bounded exponential backoff; actual timer and network scheduling are external."""
    if type(view) is not int or view<0 or base<=0 or cap<base:raise ValueError("invalid timeout")
    return min(cap,base*2**min(view,30))
