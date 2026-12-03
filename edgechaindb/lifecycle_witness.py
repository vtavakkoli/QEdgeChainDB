"""Run on independent host against consistent candidate snapshot."""
import argparse
import os
import tempfile
from pathlib import Path
from .canonical import dumps,loads
from .store import Database
from .lifecycle import verify_lifecycle,check_anchor,sign_anchor
from .hardware_signer import configured_signer

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--snapshot",required=True);p.add_argument("--key",required=True);p.add_argument("--anchor",required=True)
    a=p.parse_args()
    if not Path(a.snapshot).is_file():
        p.error("snapshot must exist")
    db=Database(a.snapshot)
    if not db.pki_root:raise ValueError("pinned root required")
    with db.connect() as c:
        c.execute("BEGIN")
        heads=verify_lifecycle(c,db.pki_root)
    key=configured_signer(a.key);target=Path(a.anchor);identity=os.environ["QEDGECHAIN_LEDGER_ID"]
    if target.exists() and not check_anchor(loads(target.read_bytes()),key.public_bytes,identity,heads):
        raise ValueError("previous witness anchor not present in history")
    fd,name=tempfile.mkstemp(dir=target.parent,prefix=".pki-anchor-")
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(dumps(sign_anchor(key,identity,heads)));out.flush();os.fsync(out.fileno())
        os.replace(name,target)
    finally:
        Path(name).unlink(missing_ok=True)

if __name__=="__main__":
    main()
