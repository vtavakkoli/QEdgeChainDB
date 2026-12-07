"""Actual loopback HTTP multi-device workload with abrupt gateway process restart.

One process hosts co-located authority keys in explicit lab mode. Not networked BFT,
physical power-loss testing, or secure production TLS. Every logical record is
compared with the independent source workload after recovery.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
from pathlib import Path
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import httpx
from ..crypto import KeyPair
from ..device import DeviceClient
from ..outbox import DurableOutbox
from ..canonical import loads
from ..store import Database
from ..ledger import EdgeChainLedger
from .pq_research import quantile

SERVER = """
import sys, uvicorn
from edgechaindb.api import create_app
app=create_app(database_path=sys.argv[1],node_key_path=sys.argv[2],node_id='paper-gateway',quorum_threshold=int(sys.argv[3]),authority_count=int(sys.argv[4]),batch_size=int(sys.argv[5]))
uvicorn.run(app,host='127.0.0.1',port=int(sys.argv[6]),log_level='warning',access_log=False)
"""

def _port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def _request(client,method,path,**kwargs):
    r=client.request(method,path,**kwargs);r.raise_for_status();return r.json()

def _wait(proc,url):
    end=time.monotonic()+30
    while time.monotonic()<end:
        if proc.poll() is not None:raise RuntimeError("gateway exited before health check")
        try:
            with httpx.Client(base_url=url,timeout=1,trust_env=False) as c:
                return _request(c,"GET","/health")
        except httpx.HTTPError:time.sleep(.1)
    raise TimeoutError("gateway startup")

def trial(out,devices,records,batch,encrypted,crash,rep,seed=2026,block_size=16):
    if not (1<=devices<=32 and 3<=records<=2000 and 1<=batch<=128 and block_size>=1):
        raise ValueError("invalid study budget")
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);dbfile=root/"ledger.db";secret=root/"storage.key";obkey=root/"outbox.key"
        secret.write_bytes(os.urandom(32));obkey.write_bytes(os.urandom(32))
        env={k:v for k,v in os.environ.items() if not k.startswith(("QEDGECHAIN_","EDGECHAIN_"))}
        env.update(QEDGECHAIN_LAB_MODE="1",EDGECHAIN_CLUSTER_CONTROL_ENABLED="0",EDGECHAIN_LOG_LEVEL="WARNING")
        if encrypted:env.update(QEDGECHAIN_STORAGE_KEY_FILE=str(secret),QEDGECHAIN_OUTBOX_KEY_FILE=str(obkey))
        port=_port();url=f"http://127.0.0.1:{port}";proc=None
        def start(logname):
            nonlocal proc
            with (out/logname).open("wb") as log:
                proc=subprocess.Popen([sys.executable,"-c",SERVER,str(dbfile),str(root/"gateway.key"),"3","4",str(block_size),str(port)],env=env,stdout=log,stderr=subprocess.STDOUT)
            return _wait(proc,url)
        def stop(kill=False):
            nonlocal proc
            if proc is not None and proc.poll() is None:
                if kill:proc.kill()
                else:proc.terminate()
                try:proc.wait(timeout=15)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            proc=None
        keys={f"device-{i:03d}":KeyPair.generate() for i in range(devices)}
        clients={name:DeviceClient(name,key) for name,key in keys.items()}
        expected={};signed={name:[] for name in keys};outboxes={}
        for i,name in enumerate(keys):
            rng=random.Random(seed+rep*100003+i)
            expected[name]=[{"event_type":"reading","device_time_ms":1700000000000+j,"payload":{"source":name,"index":j,"value":rng.randrange(100000),"private":"paper-test-sensitive"}} for j in range(records)]
        def generate(name,rows,ob):
            d=clients[name]
            for i in range(0,len(rows),batch):
                group=rows[i:i+batch]
                e=(d.create_event(group[0]["event_type"],group[0]["payload"],device_time_ms=group[0]["device_time_ms"]) if batch==1 else d.create_signed_batch(group,device_time_ms=group[0]["device_time_ms"]))
                wire=e.to_wire();ob.append(wire);signed[name].append(wire)
        def send(name,ob,keep_last=False):
            lat=[];dupes=0;wire_bytes=0
            with httpx.Client(base_url=url,timeout=30,trust_env=False) as c:
                _request(c,"POST","/devices",json={"device_id":name,"public_key":keys[name].public_bytes.hex()})
                items=ob.items()
                for i,wire in enumerate(items):
                    t=time.perf_counter_ns()
                    wire_bytes+=len(httpx.Request("POST",url+"/events",json=wire).content)
                    ack=_request(c,"POST","/events",json=wire)
                    lat.append((time.perf_counter_ns()-t)/1e6)
                    if not ack.get("accepted") or ack["event_hash"]!=wire["event_hash"]:raise RuntimeError("acknowledgment mismatch")
                    dupes+=int(ack.get("duplicate",False))
                    if not (keep_last and i==len(items)-1):ob.acknowledge(wire["sequence"])
            return lat,dupes,wire_bytes
        def parallel(fn):
            with ThreadPoolExecutor(max_workers=devices) as ex:return list(ex.map(fn,keys))
        try:
            with patch.dict(os.environ,env,clear=True):
                outboxes={name:DurableOutbox(root/(name+".queue")) for name in keys}
                start("gateway-before.log")
                begin=time.perf_counter();cut=records//3
                for name in keys:generate(name,expected[name][:cut],outboxes[name])
                first=parallel(lambda n:send(n,outboxes[n],keep_last=crash))
                with httpx.Client(base_url=url,timeout=30,trust_env=False) as c:
                    pre=_request(c,"GET","/health")
                if pre["events"]!=sum(len(signed[n]) for n in keys):raise RuntimeError("pre-crash count mismatch")
                recovery_start=None;outage=0.0;restart_health=None
                if crash:
                    stop(kill=True);down=time.perf_counter()
                for name in keys:generate(name,expected[name][cut:],outboxes[name])
                if crash:
                    # Reopen durable outboxes to exercise persistence; queued data includes
                    # the acknowledged-but-not-locally-removed tail of phase one.
                    outboxes={name:DurableOutbox(root/(name+".queue")) for name in keys}
                    if any(len(q)==0 for q in outboxes.values()):raise RuntimeError("missing offline queue")
                    restart_health=start("gateway-after.log");outage=time.perf_counter()-down
                    if restart_health["events"]!=pre["events"]:raise RuntimeError("acknowledged event lost on process restart")
                    recovery_start=time.perf_counter()
                second=parallel(lambda n:send(n,outboxes[n]))
                if any(len(q) for q in outboxes.values()):raise RuntimeError("outbox not drained")
                recovery_seconds=time.perf_counter()-recovery_start if recovery_start is not None else None
                with httpx.Client(base_url=url,timeout=120,trust_env=False) as c:
                    while True:
                        health=_request(c,"GET","/health")
                        if health["pending_events"]==0:break
                        _request(c,"POST","/blocks/seal",params={"max_events":block_size})
                        if _request(c,"GET","/health")["pending_events"]>=health["pending_events"]:raise RuntimeError("sealing stalled")
                    health=_request(c,"GET","/health");verified=_request(c,"GET","/verify")
                    blocks=_request(c,"GET","/blocks");info=_request(c,"GET","/database/info",params={"quick_check":"true"})
                    tips={d["device_id"]:d for d in _request(c,"GET","/devices")}
                    proof_count=0;block_map={b["height"]:b for b in blocks}
                    for name in keys:
                        if tips[name]["last_event_hash"]!=signed[name][-1]["event_hash"] or tips[name]["last_sequence"]!=len(signed[name]):raise RuntimeError("source tip mismatch")
                        for item in (signed[name][0],signed[name][-1]):
                            proof=_request(c,"GET","/proofs/"+item["event_hash"])
                            b=block_map[proof["block_height"]]
                            if proof["event_hash"]!=item["event_hash"] or proof["block_hash"]!=b["block_hash"] or proof["merkle_root"]!=b["merkle_root"] or not EdgeChainLedger.verify_event_proof(proof):raise RuntimeError("invalid source proof")
                            proof_count+=1
                elapsed=time.perf_counter()-begin
                envelopes=sum(map(len,signed.values()))
                if not (verified["valid"] and info["quick_check"]=="ok" and health["events"]==health["finalized_events"]==envelopes and health["pending_events"]==0 and health["open_proposal"] is None and all(b["status"]=="finalized" and b["signature_count"]>=3 for b in blocks)):raise RuntimeError("ledger acceptance failed")
                stop()
                # Independently decode all committed logical records from SQLite,
                # not just gateway counts. The application cipher is used only to read
                # authenticated fields; the source expected workload is retained separately.
                db=Database(dbfile)
                observed={name:[] for name in keys}
                rows=db.all_events()
                for row in sorted(rows,key=lambda r:(r["device_id"],r["sequence"])):
                    payload=loads(row["payload_cbor"])
                    if row["event_type"]=="qedge:signed-batch:v1":observed[row["device_id"]].extend(payload["records"])
                    else:observed[row["device_id"]].append({"event_type":row["event_type"],"device_time_ms":row["device_time_ms"],"payload":payload})
                if observed!=expected:raise RuntimeError("logical-record loss, corruption or reordering")
                if encrypted:
                    with sqlite3.connect(dbfile) as raw:
                        for payload,unsigned in raw.execute("SELECT payload_cbor,unsigned_cbor FROM events"):
                            if not payload.startswith(b"QE1") or not unsigned.startswith(b"QE1") or b"paper-test-sensitive" in payload+unsigned:raise RuntimeError("plaintext disclosure")
                combined=first+second;lat=[v for entry in combined for v in entry[0]]
                duplicates=sum(entry[1] for entry in combined)
                if duplicates!=(devices if crash else 0):raise RuntimeError("unexpected duplicate retry count")
                result={"status":"PASS","rep":rep,"seed":seed,"devices":devices,"records_per_device":records,"records":devices*records,"batch_size":batch,"encrypted":encrypted,"crash":crash,"authority_count":4,"threshold":3,"block_size":block_size,"envelopes":envelopes,"finalized_envelopes":health["finalized_events"],"finalized_logical_records":devices*records,"source_proofs_checked":proof_count,"duplicates":duplicates,"outage_seconds":outage,"recovery_seconds":recovery_seconds,"elapsed_seconds":elapsed,"records_s":devices*records/elapsed,"http_p95_ms":quantile(lat,.95),"submitted_json_bytes":sum(entry[2] for entry in combined),"signature_bytes":3309*envelopes,"storage_bytes":dbfile.stat().st_size,"ledger_valid":verified["valid"],"quick_check":info["quick_check"]}
                (out/"result.json").write_text(json.dumps(result,indent=2));return result
        finally:stop()

def main():
    p=argparse.ArgumentParser();p.add_argument("--profile",choices=["pilot","full"],default="pilot");p.add_argument("--out",required=True);a=p.parse_args()
    root=Path(a.out);root.mkdir(parents=True,exist_ok=False)
    reps,counts,records,batches=(1,[2],24,[1,8]) if a.profile=="pilot" else (5,[1,5,20],120,[1,8,32])
    plan=[(r,n,b,e,c) for r in range(reps) for n in counts for b in batches for e in (False,True) for c in (False,True)]
    random.Random(2026).shuffle(plan)
    rows=[]
    for i,(r,n,b,e,c) in enumerate(plan):
        run=root/f"run-{i:03d}"
        try:row=trial(run,n,records,b,e,c,r)
        except Exception as exc:
            row={"status":"FAIL","rep":r,"seed":2026,"devices":n,"records_per_device":records,"records":n*records,"batch_size":b,"encrypted":e,"crash":c,"authority_count":4,"threshold":3,"block_size":16,"error":f"{type(exc).__name__}: {exc}"}
            run.mkdir(exist_ok=True);(run/"result.json").write_text(json.dumps(row,indent=2))
        rows.append(row);print(json.dumps(row),flush=True)
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with (root/"results.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader();writer.writerows(rows)
    summary={"profile":a.profile,"planned":len(plan),"passed":sum(r["status"]=="PASS" for r in rows),"failed":sum(r["status"]!="PASS" for r in rows),"python":sys.version,"platform":platform.platform(),"cryptography":importlib.metadata.version("cryptography"),"sqlite":sqlite3.sqlite_version,"sha256":hashlib.sha256((root/"results.csv").read_bytes()).hexdigest(),"scope":"real concurrent loopback HTTP, process crash, co-located lab quorum; not physical power loss or distributed BFT"}
    (root/"summary.json").write_text(json.dumps(summary,indent=2));print(json.dumps(summary))
    raise SystemExit(1 if summary["failed"] else 0)

if __name__=="__main__":main()
