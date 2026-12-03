"""Compare pinned upstream and current source in separate processes, same runtime.

Use an isolated research machine with QEdgeChainDB dependencies installed.
No automatic cloning or installation of code.
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

UPSTREAM="37d5f64a3933cd8b3747923cb6f88f6aecb50b8f"

def revision(path):
    if subprocess.check_output(["git","-C",str(path),"status","--porcelain","--untracked-files=no"],text=True).strip():
        raise ValueError(f"tracked source changes in {path}")
    return subprocess.check_output(["git","-C",str(path),"rev-parse","HEAD"],text=True).strip()

def worker(source,seed,rep,total,size):
    sys.path.insert(0,str(source))
    from edgechaindb.crypto import KeyPair
    from edgechaindb.device import DeviceClient
    from edgechaindb.ledger import EdgeChainLedger
    from edgechaindb.store import Database
    rng=random.Random(seed+rep*100003+size)
    payloads=[{"value":rng.randrange(100000),"data":rng.randbytes(size).hex()} for _ in range(total)]
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/"db"
        db=Database(path);ledger=EdgeChainLedger(db)
        device_key=KeyPair.generate();authority=KeyPair.generate()
        device=DeviceClient("d",device_key);ledger.register_device("d",device_key.public_bytes);ledger.register_authority("a",authority.public_bytes)
        wire=sig=0;t=time.perf_counter_ns()
        for i,payload in enumerate(payloads):
            event=device.create_event("reading",payload,device_time_ms=1700000000000+i)
            wire+=len(json.dumps(event.to_wire(),separators=(",",":")).encode());sig+=len(event.signature)
            ledger.accept_event(event)
            if (i+1)%32==0:ledger.propose_block("a",authority.private_key,max_events=32)
        if db.pending_count():ledger.propose_block("a",authority.private_key,max_events=32)
        elapsed=(time.perf_counter_ns()-t)/1e9
        t=time.perf_counter_ns();valid=ledger.verify_all()["valid"];verify=(time.perf_counter_ns()-t)/1e6
        if not valid:raise RuntimeError("invalid ledger")
        with sqlite3.connect(path) as raw:
            raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            allocated=raw.execute("PRAGMA page_count").fetchone()[0]*raw.execute("PRAGMA page_size").fetchone()[0]
        print(json.dumps({"rep":rep,"records":total,"payload_bytes":size,"elapsed_s":elapsed,"records_s":total/elapsed,
                          "signature_bytes":sig,"wire_bytes":wire,"allocated_db_bytes":allocated,"verify_ms":verify,"blocks":len(db.all_blocks())}))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path);p.add_argument("--out",type=Path);p.add_argument("--source",type=Path);p.add_argument("--worker",action="store_true")
    p.add_argument("--seed",type=int,default=2026);p.add_argument("--rep",type=int,default=0);p.add_argument("--records",type=int,default=256);p.add_argument("--size",type=int,default=64);p.add_argument("--repetitions",type=int,default=10)
    a=p.parse_args()
    if a.worker:worker(a.source,a.seed,a.rep,a.records,a.size);return
    if not a.upstream or not a.out or not 1<=a.records<=100000 or not 1<=a.repetitions<=100:p.error("upstream, output and bounded budget required")
    current=Path(__file__).resolve().parents[1]
    sources={"edgechaindb":a.upstream.resolve(),"qedgechaindb":current}
    commits={name:revision(path) for name,path in sources.items()}
    if commits["edgechaindb"]!=UPSTREAM:raise ValueError("wrong upstream baseline revision")
    a.out.mkdir(parents=True,exist_ok=False)
    env={k:v for k,v in os.environ.items() if not k.startswith("QEDGECHAIN_")}
    env["QEDGECHAIN_LAB_MODE"]="1";env.pop("PYTHONPATH",None)
    plan=[(rep,name) for rep in range(a.repetitions) for name in sources];random.Random(a.seed).shuffle(plan)
    rows=[]
    for rep,name in plan:
        result=subprocess.check_output([sys.executable,str(Path(__file__).resolve()),"--worker","--source",str(sources[name]),"--rep",str(rep),"--seed",str(a.seed),"--records",str(a.records),"--size",str(a.size)],env=env,text=True,cwd=sources[name])
        rows.append({"system":name,**json.loads(result.splitlines()[-1])})
    raw=a.out/"matched_raw.csv"
    with raw.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    (a.out/"manifest.json").write_text(json.dumps({"commits":commits,"seed":a.seed,"repetitions":a.repetitions,"python":sys.version,"platform":platform.platform(),"sqlite":sqlite3.sqlite_version,"sha256":hashlib.sha256(raw.read_bytes()).hexdigest(),"scope":"single-record plaintext ledger, one authority, block size 32; upstream and current run in same environment"},indent=2))

if __name__=="__main__":main()
