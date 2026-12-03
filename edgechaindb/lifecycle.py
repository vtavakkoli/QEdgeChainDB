"""Append-only PKI lifecycle journal; independent anchor detects history rollback."""
import os
from pathlib import Path
from .canonical import dumps,loads
from .crypto import sha384,verify_signature,key_id
from .advanced_security import message

GENESIS=b"\x00"*48

def next_digest(previous,position,record):
    return sha384(message("pki-log",{"previous":previous,"position":position,"record":record}))

def append_record(db,record):
    row=db.execute("SELECT position,digest FROM lifecycle_log ORDER BY position DESC LIMIT 1").fetchone()
    pos,previous=(row[0]+1,row[1]) if row else (1,GENESIS)
    db.execute("INSERT INTO lifecycle_log VALUES(?,?,?)",(pos,dumps(record),next_digest(previous,pos,record)))

def verify_lifecycle(db,root):
    heads=[GENESIS]; certificates={}; current={}
    for pos,raw,digest in db.execute("SELECT position,record,digest FROM lifecycle_log ORDER BY position"):
        r=loads(raw)
        if pos!=len(heads) or digest!=next_digest(heads[-1],pos,r):
            raise ValueError("journal chain mismatch")
        if r["kind"]=="certificate":
            cert=r["certificate"];b=cert["body"];subject=b["subject"];generation=b["generation"]
            old=current.get(subject)
            if generation!=(old[0]+1 if old else 1) or not verify_signature(root,cert["signature"],message("identity",b)) or not verify_signature(b["public_key"],r["proof"],message("possession",b)):
                raise ValueError("invalid certificate history")
            start=r["start_sequence"]
            if type(start) is not int or start<1 or (not old and start!=1) or (old and start<old[2]):
                raise ValueError("invalid sequence boundary")
            certificates[(subject,generation)]=[start,dumps(cert),r["proof"],None]
            current[subject]=(generation,b["public_key"],start,False)
        elif r["kind"]=="revocation":
            b=r["body"];subject=b["subject"];old=current.get(subject)
            if not old or old[0]!=b["generation"] or old[3] or not verify_signature(root,r["signature"],message("revocation",b)):
                raise ValueError("invalid revocation history")
            certificates[(subject,old[0])][3]=dumps({"body":b,"signature":r["signature"]})
            current[subject]=(*old[:3],True)
        else:
            raise ValueError("unknown lifecycle record")
        heads.append(digest)
    actual={(row[0],row[1]):list(row[2:]) for row in db.execute("SELECT device_id,generation,start_sequence,certificate,proof,revoked FROM device_certificates")}
    if actual!=certificates:
        raise ValueError("certificate table differs from journal")
    devices={row[0]:(row[1],row[2],row[3]) for row in db.execute("SELECT device_id,public_key,key_id,status FROM devices")}
    expected={s:(v[1],key_id(v[1]),"revoked" if v[3] else "active") for s,v in current.items()}
    if devices!=expected:
        raise ValueError("device state differs from journal")
    return heads

def sign_anchor(signer,ledger_id,heads):
    b={"ledger":ledger_id,"position":len(heads)-1,"digest":heads[-1]}
    return {"body":b,"signature":signer.sign(message("pki-anchor",b))}

def check_anchor(anchor,public,ledger_id,heads):
    b=anchor["body"];p=b["position"]
    return (b["ledger"]==ledger_id and type(p) is int and 0<=p<len(heads)
            and b["digest"]==heads[p] and verify_signature(public,anchor["signature"],message("pki-anchor",b)))

def verify_external_anchor(heads):
    path=os.getenv("QEDGECHAIN_PKI_ANCHOR_FILE");public=os.getenv("QEDGECHAIN_PKI_WITNESS_PUBLIC_FILE")
    if path or public:
        if not path or not public or not os.getenv("QEDGECHAIN_LEDGER_ID"):
            raise ValueError("incomplete PKI anchor configuration")
        if not check_anchor(loads(Path(path).read_bytes()),Path(public).read_bytes(),os.environ["QEDGECHAIN_LEDGER_ID"],heads):
            raise ValueError("PKI anchor mismatch")
