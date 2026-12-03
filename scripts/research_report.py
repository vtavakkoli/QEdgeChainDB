"""Summarize research evidence without manufacturing metrics or pooling trial types."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from statistics import median

def report(root):
    root=Path(root)
    with (root/"pq-study/crypto_raw.csv").open() as f:crypto=list(csv.DictReader(f))
    with (root/"pq-study/ledger_raw.csv").open() as f:ledger=list(csv.DictReader(f))
    with (root/"matched/matched_raw.csv").open() as f:matched=list(csv.DictReader(f))
    bft=json.loads((root/"bft.json").read_text())
    recovery=json.loads((root/"recovery.json").read_text())
    batching=json.loads((root/"batching.json").read_text())
    def group(rows,keys,metrics):
        groups={}
        for r in rows:groups.setdefault(tuple(r[k] for k in keys),[]).append(r)
        return [{**dict(zip(keys,k)),"runs":len(v),**{m:median(float(r[m]) for r in v) for m in metrics}} for k,v in sorted(groups.items())]
    paths=[root/"pq-study/manifest.json",root/"matched/manifest.json",root/"bft.json",root/"batching.json",root/"recovery.json"]
    out={"crypto":group(crypto,["algorithm","payload_bytes"],["signature_bytes","public_key_bytes","sign_p50_ms","verify_p50_ms"]),
         "ledger":group(ledger,["batch_size","encrypted","payload_bytes"],["records_s","wire_bytes","allocated_db_bytes","signature_bytes"]),
         "matched":group(matched,["system","payload_bytes"],["records_s","wire_bytes","allocated_db_bytes","signature_bytes"]),
         "bft":{"passed":bft["passed"],"total":bft["total"],"quorum_model":bft["quorum_model"]},
         "security":{"passed":recovery["passed"],"total":recovery["total"]},
         "batching":group(batching["rows"],["workload","policy","max_records"],["signature_bytes","queue_p95_ms","deadline_violations"]),
         "inputs":{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
         "notes":["Run-level medians. Smoke results are preliminary, no population-level claims.","BFT reference and virtual batching are not deployed network results.","Security cases are selected tests, not an independent audit."]}
    (root/"research-summary.json").write_text(json.dumps(out,indent=2))
    print(json.dumps(out,separators=(",",":")))
    if bft["passed"]!=bft["total"] or recovery["passed"]!=recovery["total"]:raise SystemExit(1)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--root",required=True);report(p.parse_args().root)
