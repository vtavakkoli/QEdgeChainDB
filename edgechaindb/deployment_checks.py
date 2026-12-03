"""Operator-run deployment evidence. Never equate software checks with hardware attestation."""
import argparse
import json
import os
import re
import secrets
import subprocess
from pathlib import Path
from datetime import datetime,timezone

def run(args, timeout=20):
    return subprocess.run(args,input=b"",stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout,check=False)

def require_crypt_volume(path):
    p=Path(path).resolve(strict=True)
    r=run(["findmnt","--noheadings","--output","SOURCE","--target",str(p)])
    source=r.stdout.decode().strip()
    if r.returncode or not source.startswith("/dev/mapper/") or "[" in source:
        raise ValueError(f"{p} must reside directly on a mapped encrypted volume")
    r=run(["cryptsetup","status",source])
    output=r.stdout.decode()
    if r.returncode or not re.search(r"^\s*type:\s*LUKS2\s*$",output,re.M) or not re.search(r"^\s*cipher:\s*aes-xts-plain64\s*$",output,re.M) or not re.search(r"^\s*keysize:\s*512\s+bits\s*$",output,re.M):
        raise ValueError(f"{p}: required LUKS2 AES-XTS with two 256-bit keys not verified")
    return {"path":str(p),"mapper":source,"cipher":"AES-256-XTS","luks":2}

def tls_check(host,port,ca,connect_host=None):
    if not re.fullmatch(r"[A-Za-z0-9.-]+",host) or not 1<=port<=65535:
        raise ValueError("invalid DNS host or port")
    if connect_host is not None and not re.fullmatch(r"[A-Za-z0-9.-]+",connect_host):
        raise ValueError("invalid connect host")
    common=["openssl","s_client","-connect",f"{connect_host or host}:{port}","-servername",host,
            "-verify_hostname",host,"-verify_return_error","-CAfile",str(ca),"-tls1_3","-brief",
            "-ciphersuites","TLS_AES_256_GCM_SHA384"]
    good=run(common+["-groups","X25519MLKEM768"])
    output=good.stdout.decode(errors="replace")
    if good.returncode or not re.search(r"Negotiated TLS1\.3 group:\s*X25519MLKEM768\b",output) or "Verification: OK" not in output or "TLS_AES_256_GCM_SHA384" not in output:
        raise ValueError("hybrid handshake or certificate verification failed: "+output[-1500:])
    bad=run(common+["-groups","X25519"])
    if bad.returncode==0 or "CONNECTION ESTABLISHED" in bad.stdout.decode(errors="replace"):
        raise ValueError("classical-only handshake accepted")
    # Require explicit handshake rejection, not a transient connectivity failure.
    if not re.search(r"alert handshake failure|alert number 40|no suitable key share|alert insufficient security",bad.stdout.decode(errors="replace"),re.I):
        raise ValueError("classical-only probe inconclusive")
    return {"host":host,"port":port,"group":"X25519MLKEM768","cipher":"TLS_AES_256_GCM_SHA384","verified_certificate":True,"classical_only_rejected":True,"openssl":run(["openssl","version"]).stdout.decode().strip()}

def signer_check(socket_path,public_file,trials=5):
    from .hardware_signer import SocketSigner
    from .crypto import verify_signature,key_id
    if not 1<=trials<=100:raise ValueError("invalid trial count")
    public=Path(public_file).read_bytes();s=SocketSigner(socket_path,public)
    for _ in range(trials):
        challenge=b"QEdgeChainDB deployment challenge:"+secrets.token_bytes(64)
        signature=s.sign(challenge)
        if not verify_signature(public,signature,challenge) or verify_signature(public,signature,challenge+b"x"):
            raise ValueError("provider challenge failed")
    return {"key_id":key_id(public),"challenge_trials":trials,"signature_verified":True,
            "hardware_attestation_verified":False,"note":"Independent vendor-specific attestation and non-exportability evidence required."}

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="check",required=True)
    v=sub.add_parser("volume");v.add_argument("paths",nargs="+")
    t=sub.add_parser("tls");t.add_argument("--host",required=True);t.add_argument("--port",type=int,default=443);t.add_argument("--ca",required=True);t.add_argument("--connect-host")
    s=sub.add_parser("signer");s.add_argument("--socket",required=True);s.add_argument("--public",required=True);s.add_argument("--trials",type=int,default=5)
    a=p.parse_args()
    if a.check=="volume": result=[require_crypt_volume(path) for path in a.paths]
    elif a.check=="tls":result=tls_check(a.host,a.port,a.ca,a.connect_host)
    else:result=signer_check(a.socket,a.public,a.trials)
    print(json.dumps({"check":a.check,"checked_at":datetime.now(timezone.utc).isoformat(),"evidence":result},indent=2))

if __name__=="__main__":
    main()
