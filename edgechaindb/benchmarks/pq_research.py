"""Controlled PQ microbenchmarks and end-to-end batch/AEAD ablations.

Outputs raw independent-run rows; do not treat records within a run as replicates.
"""
import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import sqlite3
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey,MLDSA65PrivateKey,MLDSA87PrivateKey
from ..crypto import SIGN_CONTEXT,KeyPair
from ..device import DeviceClient
from ..ledger import EdgeChainLedger
from ..store import Database
from ..canonical import dumps

def ns():return time.perf_counter_ns()
def quantile(values,p):
    x=sorted(values)
    i=(len(x)-1)*p;lo=int(i);hi=min(lo+1,len(x)-1)
    return x[lo]+(x[hi]-x[lo])*(i-lo)

def crypto_trial(seed,rep,algorithm,size,iterations):
    rng=random.Random(seed+rep*100003+size)
    messages=[rng.randbytes(size) for _ in range(iterations+5)]
    klass={"ed25519":Ed25519PrivateKey,"ml-dsa-44":MLDSA44PrivateKey,"ml-dsa-65":MLDSA65PrivateKey,"ml-dsa-87":MLDSA87PrivateKey}[algorithm]
    t=ns();key=klass.generate();keygen=(ns()-t)/1e6
    public=key.public_key()
    def sign(m):return key.sign(m) if algorithm=="ed25519" else key.sign(m,SIGN_CONTEXT)
    def verify(s,m):return public.verify(s,m) if algorithm=="ed25519" else public.verify(s,m,SIGN_CONTEXT)
    for m in messages[:5]:verify(sign(m),m)
    sign_ms=[];verify_ms=[]
    for m in messages[5:]:
        t=ns();sig=sign(m);sign_ms.append((ns()-t)/1e6)
        t=ns();verify(sig,m);verify_ms.append((ns()-t)/1e6)
    return {"study":"crypto","rep":rep,"algorithm":algorithm,"payload_bytes":size,"iterations":iterations,
            "keygen_ms":keygen,"public_key_bytes":len(public.public_bytes_raw()),"signature_bytes":len(sig),
            "sign_p50_ms":statistics.median(sign_ms),"sign_p95_ms":quantile(sign_ms,.95),
            "verify_p50_ms":statistics.median(verify_ms),"verify_p95_ms":quantile(verify_ms,.95)}

def ledger_trial(seed,rep,batch_size,encrypted,total,payload_bytes):
    rng=random.Random(seed+rep*100003+payload_bytes)
    records=[{"event_type":"reading","device_time_ms":1700000000000+i,"payload":{"value":rng.randrange(100000),"data":rng.randbytes(payload_bytes).hex()}} for i in range(total)]
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);path=root/"ledger.db";secret=root/"secret"
        secret.write_bytes(os.urandom(32))
        # isolated benchmark configuration; do not modify operator secrets
        env={k:v for k,v in os.environ.items() if not k.startswith("QEDGECHAIN_")}
        env["QEDGECHAIN_LAB_MODE"]="1"
        if encrypted:env["QEDGECHAIN_STORAGE_KEY_FILE"]=str(secret)
        with patch.dict(os.environ,env,clear=True):
            db=Database(path);ledger=EdgeChainLedger(db)
            key=KeyPair.generate();authority=KeyPair.generate()
            ledger.register_device("device",key.public_bytes);ledger.register_authority("authority",authority.public_bytes)
            device=DeviceClient("device",key)
            signing=[];ingest=[];wire=0;sig_bytes=0;events=0
            start=ns()
            for i in range(0,total,batch_size):
                group=records[i:i+batch_size]
                t=ns()
                event=(device.create_event(group[0]["event_type"],group[0]["payload"],device_time_ms=group[0]["device_time_ms"]) if batch_size==1 else device.create_signed_batch(group,device_time_ms=group[0]["device_time_ms"]))
                signing.append((ns()-t)/1e6)
                wire+=len(json.dumps(event.to_wire(),separators=(",",":")).encode())
                sig_bytes+=len(event.signature)
                t=ns();ledger.accept_event(event);ingest.append((ns()-t)/1e6);events+=1
                if events%32==0:ledger.propose_block("authority",authority,max_events=32)
            if db.pending_count():ledger.propose_block("authority",authority,max_events=32)
            elapsed=(ns()-start)/1e9
            t=ns();valid=ledger.verify_all()["valid"];verify_ms=(ns()-t)/1e6
            if not valid:raise RuntimeError("benchmark ledger invalid")
            with sqlite3.connect(path) as raw:
                raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                allocated=raw.execute("PRAGMA page_count").fetchone()[0]*raw.execute("PRAGMA page_size").fetchone()[0]
            return {"study":"ledger","rep":rep,"batch_size":batch_size,"encrypted":encrypted,"records":total,
                    "payload_bytes":payload_bytes,"envelopes":events,"blocks":len(db.all_blocks()),"wire_bytes":wire,
                    "signature_bytes":sig_bytes,"allocated_db_bytes":allocated,"elapsed_s":elapsed,
                    "records_s":total/elapsed,"sign_p50_ms":statistics.median(signing),
                    "ingest_p95_ms":quantile(ingest,.95),"full_verify_ms":verify_ms,"valid":valid}

def summary(rows,group,metrics,seed):
    grouped={}
    for row in rows:
        key=tuple(row[k] for k in group)
        grouped.setdefault(key,[]).append(row)
    result=[]
    rng=random.Random(seed)
    for key,rs in grouped.items():
        out=dict(zip(group,key));out["independent_runs"]=len(rs)
        for metric in metrics:
            xs=[r[metric] for r in rs];out[metric+"_median"]=statistics.median(xs)
            if len(xs)>=5:
                boot=[statistics.median(rng.choices(xs,k=len(xs))) for _ in range(2000)]
                out[metric+"_ci95_low"]=quantile(boot,.025);out[metric+"_ci95_high"]=quantile(boot,.975)
            else:out[metric+"_ci95_low"]=None;out[metric+"_ci95_high"]=None
        result.append(out)
    return result

def write_csv(path,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader();writer.writerows(rows)

def run(profile,seed,out):
    config={"smoke":(2,12,16,[64],[1,8]),"full":(10,250,256,[64,256],[1,4,16,64,128])}
    reps,iters,total,sizes,batches=config[profile]
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    crypto=[];ledger=[];rng=random.Random(seed)
    plan=[(rep,alg,size) for rep in range(reps) for alg in ("ed25519","ml-dsa-44","ml-dsa-65","ml-dsa-87") for size in sizes];rng.shuffle(plan)
    for rep,alg,size in plan:crypto.append(crypto_trial(seed,rep,alg,size,iters))
    plan=[(rep,b,e,s) for rep in range(reps) for b in batches for e in (False,True) for s in sizes if b*(2*s+100)<=60000];rng.shuffle(plan)
    for rep,b,e,s in plan:ledger.append(ledger_trial(seed,rep,b,e,total,s))
    write_csv(out/"crypto_raw.csv",crypto);write_csv(out/"ledger_raw.csv",ledger)
    write_csv(out/"crypto_summary.csv",summary(crypto,["algorithm","payload_bytes"],["sign_p50_ms","verify_p50_ms"],seed))
    write_csv(out/"ledger_summary.csv",summary(ledger,["batch_size","encrypted","payload_bytes"],["records_s","wire_bytes","allocated_db_bytes","full_verify_ms"],seed))
    try:commit=subprocess.check_output(["git","rev-parse","HEAD"],text=True,stderr=subprocess.DEVNULL).strip()
    except (OSError,subprocess.CalledProcessError):commit=os.getenv("GITHUB_SHA","unavailable")
    manifest={"profile":profile,"seed":seed,"repetitions":reps,"crypto_iterations_per_run":iters,"records_per_ledger_run":total,
              "commit":commit,"python":platform.python_version(),"platform":platform.platform(),"cpu":platform.processor(),"logical_cpus":os.cpu_count(),
              "cryptography":importlib.metadata.version("cryptography"),"sqlite":sqlite3.sqlite_version,
              "notes":["Ed25519 is a primitive comparator, not the upstream ledger.","Run-level resampling, percentile bootstrap median CI only for >=5 repetitions.","Batching changes envelope/block count at fixed records; reports do not measure sensor waiting latency.","Timing is hardware-dependent; no energy measurements.","Random workload seed does not fix cryptographic randomness."],
              "artifacts":{}}
    for path in sorted(out.glob("*.csv")):manifest["artifacts"][path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
    (out/"manifest.json").write_text(json.dumps(manifest,indent=2))
    print(json.dumps({"profile":profile,"crypto_runs":len(crypto),"ledger_runs":len(ledger),"result_dir":str(out)}))

def main():
    p=argparse.ArgumentParser();p.add_argument("--profile",choices=["smoke","full"],default="smoke");p.add_argument("--seed",type=int,default=2026);p.add_argument("--out",required=True);a=p.parse_args()
    run(a.profile,a.seed,a.out)
if __name__=="__main__":main()
