"""Measured attack/recovery cases using actual ledger state and independent anchors."""
import argparse
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from ..crypto import KeyPair
from ..device import DeviceClient
from ..store import Database
from ..ledger import EdgeChainLedger
from ..advanced_security import issue_identity,message,StorageCipher,checkpoint
from ..lifecycle import verify_lifecycle,sign_anchor
from ..canonical import dumps
from ..secure_backup import create,restore

def run(rep):
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);dbpath=root/"db";secret=root/"secret";secret.write_bytes(os.urandom(32))
        ca,device,rotated,witness,authority=[KeyPair.generate() for _ in range(5)]
        rootkey=root/"ca.pub";rootkey.write_bytes(ca.public_bytes)
        pub=root/"witness.pub";pub.write_bytes(witness.public_bytes)
        env={k:v for k,v in os.environ.items() if not k.startswith("QEDGECHAIN_")}
        env.update(QEDGECHAIN_LAB_MODE="1",QEDGECHAIN_STORAGE_KEY_FILE=str(secret),QEDGECHAIN_PKI_ROOT_PUBLIC_FILE=str(rootkey),QEDGECHAIN_LEDGER_ID="study")
        rows=[]
        def record(name,expected,fn):
            t=time.perf_counter_ns()
            try:actual=bool(fn())
            except (ValueError,InvalidTag,RuntimeError):actual=False
            rows.append({"rep":rep,"case":name,"expected_accept":expected,"actual_accept":actual,"pass":expected==actual,"elapsed_ms":(time.perf_counter_ns()-t)/1e6})
        with patch.dict(os.environ,env,clear=True):
            db=Database(dbpath);ledger=EdgeChainLedger(db)
            ledger.register_authority("a",authority.public_bytes)
            now=int(time.time())
            def cert(key,generation):
                c=issue_identity(ca,"d",key.public_bytes,generation,now-30,now+300)
                return c,key.sign(message("possession",c["body"]))
            c,p=cert(device,1)
            record("valid-enrollment",True,lambda:db.apply_device_certificate(c,p,now*1000))
            record("replayed-enrollment",False,lambda:db.apply_device_certificate(c,p,now*1000))
            d=DeviceClient("d",device)
            first=d.create_event("reading",{"private":"unique-sensitive-reading"})
            record("valid-event",True,lambda:ledger.accept_event(first)["accepted"])
            record("idempotent-retry",True,lambda:ledger.accept_event(first)["duplicate"])
            ledger.propose_block("a",authority,max_events=32)
            backup=root/"before.qeb";before=root/"before.db";bc=StorageCipher(os.urandom(32))
            create(dbpath,backup,bc);restore(backup,before,bc)
            c,p=cert(rotated,2)
            record("valid-rotation",True,lambda:db.apply_device_certificate(c,p,now*1000))
            record("old-key-after-rotation",False,lambda:ledger.accept_event(d.create_event("reading",{"x":1}))["accepted"])
            new=DeviceClient("d",rotated);new.restore(1,first.event_hash)
            second=new.create_event("reading",{"x":2})
            record("new-key-after-rotation",True,lambda:ledger.accept_event(second)["accepted"])
            ledger.propose_block("a",authority,max_events=32)
            rev={"subject":"d","generation":2}
            record("valid-revocation",True,lambda:(db.revoke_device_certificate(rev,ca.sign(message("revocation",rev))) is None))
            record("revoked-key-event",False,lambda:ledger.accept_event(new.create_event("reading",{"x":3}))["accepted"])
            with db.connect() as conn:heads=verify_lifecycle(conn,ca.public_bytes)
            anchor=root/"pki.cbor";anchor.write_bytes(dumps(sign_anchor(witness,"study",heads)))
            os.environ["QEDGECHAIN_PKI_WITNESS_PUBLIC_FILE"]=str(pub);os.environ["QEDGECHAIN_PKI_ANCHOR_FILE"]=str(anchor)
            record("anchored-current-history",True,lambda:ledger.verify_all()["valid"])
            record("lifecycle-rollback",False,lambda:EdgeChainLedger(Database(before)).verify_all()["valid"])
            del os.environ["QEDGECHAIN_PKI_WITNESS_PUBLIC_FILE"];del os.environ["QEDGECHAIN_PKI_ANCHOR_FILE"]
            tip=db.last_finalized_block();blockanchor=root/"ledger.cbor";blockanchor.write_bytes(dumps(checkpoint(witness,"study",tip["height"],tip["block_hash"])))
            os.environ["QEDGECHAIN_WITNESS_PUBLIC_FILE"]=str(pub);os.environ["QEDGECHAIN_CHECKPOINT_FILE"]=str(blockanchor)
            record("anchored-current-ledger",True,lambda:ledger.verify_all()["valid"])
            record("ledger-rollback",False,lambda:EdgeChainLedger(Database(before)).verify_all()["valid"])
            del os.environ["QEDGECHAIN_WITNESS_PUBLIC_FILE"];del os.environ["QEDGECHAIN_CHECKPOINT_FILE"]
            with sqlite3.connect(dbpath) as raw:
                ciphertext=raw.execute("select payload_cbor from events where event_hash=?",(first.event_hash,)).fetchone()[0]
                record("plaintext-disclosure",False,lambda:b"unique-sensitive-reading" in ciphertext)
                raw.execute("update events set payload_cbor=? where event_hash=?",(ciphertext[:-1]+bytes([ciphertext[-1]^1]),first.event_hash))
            record("ciphertext-tamper",False,lambda:ledger.verify_all()["valid"])
            bad=root/"bad.qeb";data=backup.read_bytes();bad.write_bytes(data[:-1]+bytes([data[-1]^1]))
            record("backup-tamper",False,lambda:(restore(bad,root/"bad.db",bc) is None))
        return rows

def main():
    p=argparse.ArgumentParser();p.add_argument("--repetitions",type=int,default=5);p.add_argument("--out",required=True);a=p.parse_args()
    if not 1<=a.repetitions<=100:p.error("invalid repetitions")
    rows=[row for i in range(a.repetitions) for row in run(i)]
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x") as f:json.dump({"rows":rows,"passed":sum(r["pass"] for r in rows),"total":len(rows)},f,indent=2)
    print(json.dumps({"passed":sum(r["pass"] for r in rows),"total":len(rows)}))
    raise SystemExit(0 if all(r["pass"] for r in rows) else 1)
if __name__=="__main__":main()
