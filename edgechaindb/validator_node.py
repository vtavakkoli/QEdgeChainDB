"""Independent fixed-membership validator. Safety-first; no view change."""
import argparse
import json
import os
import sqlite3
from pathlib import Path
from .crypto import PUBLIC_KEY_BYTES

def load_members():
    name=os.getenv("QEDGECHAIN_VALIDATORS_FILE")
    if not name:
        return None
    raw=json.loads(Path(name).read_text())
    members={n:bytes.fromhex(k) for n,k in raw.items()}
    if len(members)<4 or len(set(members.values()))!=len(members) or any(not n or len(k)!=PUBLIC_KEY_BYTES for n,k in members.items()):
        raise ValueError("invalid pinned validator manifest")
    return members

def durable_block_vote(ledger,height,authority,signer,state_path):
    if not ledger.members or ledger.members.get(authority)!=signer.public_bytes:
        raise ValueError("unknown signer")
    block=ledger.database.block(height)
    if not block or block["status"]!="proposed" or not ledger.verify_all()["valid"]:
        raise ValueError("candidate snapshot failed validation")
    digest=block["block_hash"]
    if digest!=ledger._header_from_row(block).block_hash:
        raise ValueError("header mismatch")
    with sqlite3.connect(state_path) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS votes(ledger TEXT, authority TEXT, height INTEGER, hash BLOB NOT NULL, PRIMARY KEY(ledger,authority,height))")
        db.execute("BEGIN IMMEDIATE")
        slot=(ledger.policy["ledger_id"],authority,height)
        row=db.execute("SELECT hash FROM votes WHERE ledger=? AND authority=? AND height=?",slot).fetchone()
        if row and row[0]!=digest:
            raise ValueError("equivocation refused")
        db.execute("INSERT OR IGNORE INTO votes VALUES(?,?,?,?)",(*slot,digest))
    return signer.sign(digest)

def main():
    from .ledger import EdgeChainLedger
    from .store import Database
    from .hardware_signer import configured_signer
    p=argparse.ArgumentParser(description="Validate a locally controlled candidate SQLite snapshot and emit a vote")
    p.add_argument("--snapshot",required=True)
    p.add_argument("--key",required=True)
    p.add_argument("--authority",required=True)
    p.add_argument("--height",type=int,required=True)
    p.add_argument("--state",required=True)
    a=p.parse_args()
    members=load_members()
    if not members or not Path(a.snapshot).is_file() or (not Path(a.key).is_file() and not os.getenv("QEDGECHAIN_SIGNER_SOCKET")):
        p.error("pinned membership and existing candidate and key required")
    ledger=EdgeChainLedger(Database(a.snapshot),quorum_threshold=2*len(members)//3+1)
    sig=durable_block_vote(ledger,a.height,a.authority,configured_signer(a.key),a.state)
    print(json.dumps({"authority_id":a.authority,"signature":sig.hex()}))

if __name__=="__main__":
    main()
