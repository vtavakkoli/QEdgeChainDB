"""Reproducible local cryptographic rejection and latency benchmark; not a security audit."""
import argparse
import json
import time
from statistics import median
from . import __name__ as _package
from ..crypto import KeyPair, verify_signature
from ..advanced_security import StorageCipher, sign_batch,verify_batch
from cryptography.exceptions import InvalidTag

def run(trials):
    key=KeyPair.generate()
    c=StorageCipher(b"\x01"*32) # benchmark only; never use fixed keys in deployment
    samples={"sign_ms":[],"verify_ms":[],"tamper_verify_ms":[],"encrypt_ms":[]}
    rejected=0
    for i in range(trials):
        data=str(i).encode()*128
        start=time.perf_counter_ns();sig=key.sign(data);samples["sign_ms"].append((time.perf_counter_ns()-start)/1e6)
        start=time.perf_counter_ns();valid=verify_signature(key.public_bytes,sig,data);samples["verify_ms"].append((time.perf_counter_ns()-start)/1e6)
        if not valid: raise RuntimeError("valid signature rejected")
        start=time.perf_counter_ns();bad=verify_signature(key.public_bytes,sig,data+b"x");samples["tamper_verify_ms"].append((time.perf_counter_ns()-start)/1e6)
        rejected+=not bad
        start=time.perf_counter_ns();enc=c.seal(data,["bench",i]);samples["encrypt_ms"].append((time.perf_counter_ns()-start)/1e6)
        try:
            c.open(enc[:-1]+bytes([enc[-1]^1]),["bench",i])
        except InvalidTag:
            rejected+=1
    return {"trials":trials,"attacks":2*trials,"rejected":rejected,"median_ms":{k:median(v) for k,v in samples.items()}}

def main():
    p=argparse.ArgumentParser();p.add_argument("--trials",type=int,default=100);a=p.parse_args()
    if not 1<=a.trials<=100000:p.error("trials must be 1..100000")
    r=run(a.trials);print(json.dumps(r,indent=2))
    raise SystemExit(0 if r["rejected"]==r["attacks"] else 1)

if __name__=="__main__":
    main()
