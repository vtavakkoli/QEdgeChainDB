"""Run-level descriptive statistics and paired bootstrap intervals.

Pairs are matched by seed, repetition, device count, workload and crash/encryption
condition. Failed runs are retained in denominators; successful pairs only are
used for performance ratios, with their coverage reported. No event-level
pseudo-replication. Bootstrap intervals with n=5 remain exploratory.
"""
from __future__ import annotations
import argparse
from collections import defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import statistics

METRICS=("records_s","http_p95_ms","recovery_seconds","signature_bytes","submitted_json_bytes","storage_bytes")
CONDITION=("devices","records_per_device","batch_size","encrypted","crash","authority_count","threshold","block_size")
PAIR=("seed","rep","devices","records_per_device","encrypted","crash","authority_count","threshold","block_size")

def _finite(value):
    try:
        v=float(value)
        return v if math.isfinite(v) else None
    except (ValueError,TypeError):
        return None

def _quantile(values,q):
    s=sorted(values)
    i=(len(s)-1)*q
    a=int(i)
    return s[a]+(s[min(a+1,len(s)-1)]-s[a])*(i-a)

def describe(values,seed=2026,resamples=10000):
    values=[v for v in values if v is not None]
    if not values:return {"n":0,"median":None,"range":None,"bootstrap_95":None}
    result={"n":len(values),"median":statistics.median(values),"range":[min(values),max(values)],"bootstrap_95":None}
    if len(values)>=5:
        rng=random.Random(seed)
        boot=[statistics.median(rng.choices(values,k=len(values))) for _ in range(resamples)]
        result["bootstrap_95"]=[_quantile(boot,.025),_quantile(boot,.975)]
    return result

def analyze(rows):
    groups=defaultdict(list);pairs={}
    for row in rows:
        group=tuple(row[k] for k in CONDITION)
        groups[group].append(row)
        key=tuple(row[k] for k in PAIR)+(row["batch_size"],)
        if key in pairs:raise ValueError(f"duplicate experimental repetition: {key}")
        pairs[key]=row
    summaries=[];ratios=defaultdict(list)
    for condition,items in sorted(groups.items()):
        passed=[r for r in items if r["status"]=="PASS"]
        summaries.append({"condition":dict(zip(CONDITION,condition)),"attempts":len(items),"passed":len(passed),"failed":len(items)-len(passed),
                          "metrics":{m:describe([_finite(r.get(m)) for r in passed]) for m in METRICS}})
    # Compare each nonbaseline batch to batch=1 using the same paired run.
    # For bytes and latencies the ratio is baseline/optimized; for throughput
    # it is optimized/baseline. Values >1 therefore indicate improvement.
    for key,row in pairs.items():
        batch=key[-1]
        if batch=="1":continue
        baseline=pairs.get(key[:-1]+("1",))
        condition=tuple(row[k] for k in CONDITION)
        vals={}
        if baseline and baseline["status"]==row["status"]=="PASS":
            for metric in METRICS:
                a,b=_finite(baseline.get(metric)),_finite(row.get(metric))
                if a is not None and b is not None and a>0 and b>0:
                    vals[metric]=b/a if metric=="records_s" else a/b
        ratios[condition].append((baseline is not None,vals))
    comparisons=[]
    for condition,items in sorted(ratios.items()):
        comparisons.append({"condition":dict(zip(CONDITION,condition)),"candidate_attempts":len(items),"matched_attempts":sum(x[0] for x in items),
                            "paired_speedup_or_reduction_ratio":{m:describe([x[1].get(m) for x in items]) for m in METRICS}})
    return {"attempts":len(rows),"passed":sum(r["status"]=="PASS" for r in rows),"failed":sum(r["status"]!="PASS" for r in rows),
            "groups":summaries,"paired_comparisons":comparisons,
            "method":"run-level medians; paired bootstrap percentile 95% intervals (10,000 resamples) for n>=5; exploratory small samples; performance conditional on successful runs"}

def main():
    p=argparse.ArgumentParser();p.add_argument("--http",required=True);p.add_argument("--out",required=True);a=p.parse_args()
    src=Path(a.http);out=Path(a.out)
    with src.open(encoding="utf-8-sig",newline="") as f:rows=list(csv.DictReader(f))
    if not rows:raise ValueError("empty study")
    report=analyze(rows);report["input_sha256"]=hashlib.sha256(src.read_bytes()).hexdigest()
    with out.open("x",encoding="utf-8") as f:json.dump(report,f,indent=2,allow_nan=False)
    print(json.dumps({k:report[k] for k in ("attempts","passed","failed","input_sha256")}))
if __name__=="__main__":main()
