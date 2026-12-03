"""External witness operator: independently verify and retain latest anchor."""
import argparse
import os
import tempfile
from pathlib import Path
from .advanced_security import checkpoint,verify_checkpoint
from .canonical import dumps,loads
from .hardware_signer import configured_signer
from .ledger import EdgeChainLedger
from .store import Database
from .validator_node import load_members

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--snapshot",required=True)
    p.add_argument("--witness-key",required=True)
    p.add_argument("--anchor",required=True)
    a=p.parse_args()
    members=load_members()
    if not members or not Path(a.snapshot).is_file():
        p.error("independent snapshot and pinned validators required")
    if os.getenv("QEDGECHAIN_CHECKPOINT_FILE") or os.getenv("QEDGECHAIN_WITNESS_PUBLIC_FILE"):
        p.error("witness uses its own prior anchor, not gateway checkpoint settings")
    ledger=EdgeChainLedger(Database(a.snapshot),quorum_threshold=2*len(members)//3+1)
    if not ledger.verify_all()["valid"]:
        raise ValueError("invalid snapshot")
    block=ledger.database.last_finalized_block()
    if not block:
        raise ValueError("no finalized block")
    key=configured_signer(a.witness_key)
    target=Path(a.anchor)
    identity=os.environ["QEDGECHAIN_LEDGER_ID"]
    def lookup(height):
        row=ledger.database.block(height)
        return row["block_hash"] if row and row["status"]=="finalized" else None
    if target.exists():
        old=loads(target.read_bytes())
        if not verify_checkpoint(old,key.public_bytes,identity,lookup) or block["height"]<old["body"]["height"]:
            raise ValueError("rollback or witness fork detected")
    data=dumps(checkpoint(key,identity,block["height"],block["block_hash"]))
    fd,name=tempfile.mkstemp(dir=target.parent,prefix=".anchor-")
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name,target)
    finally:
        Path(name).unlink(missing_ok=True)

if __name__=="__main__":
    main()
