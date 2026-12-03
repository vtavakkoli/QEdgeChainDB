"""Virtual-clock batching study; queue delay only, not wall-clock network results."""
import argparse
import json
import random
from pathlib import Path
from statistics import median
from ..batch_policy import BatchPolicy
from ..crypto import SIGNATURE_BYTES
from .pq_research import quantile

def workload(kind,seed,n):
    rng=random.Random(seed);now=0;rows=[]
    for i in range(n):
        if kind=="steady":gap=10
        elif kind=="sparse":gap=rng.randint(80,180)
        else:gap=rng.randint(1,4) if (i//50)%2==0 else rng.randint(40,100)
        now+=gap
        rows.append((now,{"event_type":"reading","device_time_ms":now,"payload":{"x":i}},i%97==0))
    return rows

def study(rows,mode,limit,deadline):
    p=BatchPolicy(deadline,limit,mode=mode)
    results=[]
    for t,r,critical in rows:
        if p.next_deadline is not None and p.next_deadline<=t:results.extend(p.tick(p.next_deadline))
        results.extend(p.push(r,t,critical))
    if p.next_deadline is not None:results.extend(p.tick(p.next_deadline))
    observed=[r for b in results for r in b["records"]]
    if observed!=[r for _,r,_ in rows]:raise RuntimeError("record loss or reorder")
    wait=[b["at_ms"]-t for b in results for t in b["arrivals"]]
    return {"policy":mode,"max_records":limit,"deadline_ms":deadline,"records":len(rows),"envelopes":len(results),
            "signature_bytes":len(results)*SIGNATURE_BYTES,"queue_p50_ms":median(wait),"queue_p95_ms":quantile(wait,.95),
            "queue_max_ms":max(wait),"deadline_violations":sum(x>deadline for x in wait)}

def main():
    p=argparse.ArgumentParser();p.add_argument("--records",type=int,default=2000);p.add_argument("--repetitions",type=int,default=10);p.add_argument("--out",required=True);a=p.parse_args()
    if not 1<=a.records<=100000 or not 1<=a.repetitions<=100:p.error("invalid budget")
    results=[]
    for rep in range(a.repetitions):
        for kind in ("steady","sparse","bursty"):
            rows=workload(kind,2026+rep,a.records)
            for mode,size in [("fixed",1),("fixed",8),("fixed",32),("fixed",128),("adaptive",128)]:
                results.append({"rep":rep,"workload":kind,**study(rows,mode,size,100)})
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x") as f:json.dump({"scope":"virtual queue delay, not actual network latency; signature bytes exclude framing","rows":results},f,indent=2)
    if any(r["deadline_violations"] for r in results):raise SystemExit(1)
if __name__=="__main__":main()
