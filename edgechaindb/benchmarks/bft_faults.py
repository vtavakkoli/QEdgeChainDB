"""Seeded fault-schedule experiments of the single-slot reference engine.

Local driver, actual ML-DSA signatures and durable replica DBs; no network latency
or formal liveness claim. Failed or unavailable views are explicit.
"""
import argparse
import itertools
import json
import random
import tempfile
import time
from pathlib import Path
from ..bft import Committee,Replica
from ..crypto import KeyPair,sha384

def exercise(n,scenario,seed):
    rng=random.Random(seed)
    keys={str(i):KeyPair.generate() for i in range(n)}
    c=Committee({name:key.public_bytes for name,key in keys.items()},"fault-study",1)
    f=(n-1)//3
    with tempfile.TemporaryDirectory() as td:
        def make(name):return Replica(Path(td)/name,c,name,keys[name],lambda b:b in (b"A",b"B"))
        nodes={name:make(name) for name in keys}
        names=c.names
        # The initial leader is among the unavailable replicas in the fault cases.
        down=set(names[:f]) if scenario in ("silent-leader","restart","prepared-recovery") else set()
        if scenario=="partition":down=set(names[:f+1])
        online=[x for x in names if x not in down]
        rng.shuffle(online)
        start=time.perf_counter_ns();views=0;decision=None;bad_rejected=0
        # Force a valid prepared certificate before a view change.
        if scenario=="prepared-recovery":
            p=nodes[names[0]].propose(0,b"A",[])
            votes=[nodes[x].prepare(p) for x in names[:c.q]]
            # All committers persist the same prepared value; the leader later fails.
            for x in names[:c.q]:nodes[x].commit(0,sha384(b"A"),votes)
            nodes={name:make(name) for name in keys}
        for view in range(n+1):
            views+=1
            leader=c.leader(view)
            if leader in down or len(online)<c.q:continue
            if scenario=="prepared-recovery" and view==0:continue
            changes=[nodes[x].change_view(view) for x in online] if view else []
            required=c.choose(changes,view)
            value=b"A" if required==sha384(b"A") else b"B"
            if scenario=="restart":nodes={name:make(name) for name in keys}
            p=nodes[leader].propose(view,value,changes)
            votes=[nodes[x].prepare(p) for x in online]
            if scenario=="duplicate-vote":
                try:nodes[online[0]].commit(view,sha384(value),[votes[0]]*c.q)
                except ValueError:bad_rejected+=1
            if scenario=="tampered-vote":
                forged=dict(votes[0]);sig=forged["signature"];forged["signature"]=sig[:-1]+bytes([sig[-1]^1])
                try:nodes[online[0]].commit(view,sha384(value),[forged]+votes[1:])
                except ValueError:bad_rejected+=1
            commits=[nodes[x].commit(view,sha384(value),votes) for x in online]
            decisions=[nodes[x].decide(view,value,commits) for x in online]
            if len(set(decisions))!=1:raise RuntimeError("divergent decisions")
            decision=value.decode();break
        expected=scenario!="partition"
        passed=(decision is not None)==expected and (scenario!="prepared-recovery" or decision=="A") and (scenario not in ("duplicate-vote","tampered-vote") or bad_rejected==1)
        return {"n":n,"f":f,"quorum":c.q,"scenario":scenario,"seed":seed,"unavailable":len(down),"views_attempted":views,"decision":decision,"invalid_certificates_rejected":bad_rejected,"elapsed_ms":(time.perf_counter_ns()-start)/1e6,"passed":passed}

def quorum_model(n):
    """Exhaustive intersection check for all size-q subsets, not a protocol proof."""
    f=(n-1)//3;q=2*f+1
    subsets=[set(x) for x in itertools.combinations(range(n),q)]
    smallest=min(len(a&b) for a in subsets for b in subsets)
    return {"n":n,"f":f,"quorum":q,"quorums":len(subsets),"minimum_intersection":smallest,"intersection_exceeds_f":smallest>f}

def main():
    p=argparse.ArgumentParser();p.add_argument("--repetitions",type=int,default=3);p.add_argument("--out",required=True);a=p.parse_args()
    if not 1<=a.repetitions<=100:p.error("repetitions must be 1..100")
    scenarios=("normal","silent-leader","restart","prepared-recovery","partition","duplicate-vote","tampered-vote")
    rows=[exercise(n,s,2026+r) for n in (4,7) for s in scenarios for r in range(a.repetitions)]
    model=[quorum_model(n) for n in (4,7,10)]
    result={"scope":"local reference protocol fault schedules; no network or formal liveness proof","rows":rows,"quorum_model":model,"passed":sum(r["passed"] for r in rows),"total":len(rows)}
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x") as fp:json.dump(result,fp,indent=2)
    print(json.dumps({k:result[k] for k in ("passed","total")}))
    raise SystemExit(0 if result["passed"]==result["total"] and all(r["intersection_exceeds_f"] for r in model) else 1)

if __name__=="__main__":main()
