"""Authenticated whole-database backup, bounded in memory, no plaintext staging."""
import argparse
import os
import sqlite3
import tempfile
from pathlib import Path
from .advanced_security import storage_cipher_from_env

MAX_BYTES=128*1024*1024
CONTEXT=["QEdgeChainDB","sqlite-backup",1]

def _write_new(path,data):
    target=Path(path)
    fd,name=tempfile.mkstemp(dir=target.parent,prefix=".qedge-")
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        # Atomic create without replacing an existing backup or restored DB.
        os.link(name,target)
    finally:
        Path(name).unlink(missing_ok=True)

def create(source,destination,cipher):
    src=Path(source).resolve()
    if not src.is_file():raise ValueError("source missing")
    with sqlite3.connect(src.as_uri()+"?mode=ro",uri=True) as db, sqlite3.connect(":memory:") as mem:
        size=db.execute("PRAGMA page_count").fetchone()[0]*db.execute("PRAGMA page_size").fetchone()[0]
        if size>MAX_BYTES:raise ValueError("snapshot exceeds memory budget")
        db.backup(mem)
        data=mem.serialize()
        if len(data)>MAX_BYTES:raise ValueError("snapshot exceeds memory budget")
        if mem.execute("PRAGMA quick_check").fetchone()[0]!="ok":raise ValueError("database integrity check failed")
    _write_new(destination,cipher.seal(data,CONTEXT))

def restore(source,destination,cipher):
    with open(source,"rb") as f:enc=f.read(MAX_BYTES+32)
    if len(enc)>MAX_BYTES+31:raise ValueError("backup exceeds memory budget")
    raw=cipher.open(enc,CONTEXT)
    if len(raw)>MAX_BYTES or not raw.startswith(b"SQLite format 3\x00"):
        raise ValueError("invalid SQLite snapshot")
    _write_new(destination,raw)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("operation",choices=["create","restore"])
    p.add_argument("source");p.add_argument("destination");a=p.parse_args()
    c=storage_cipher_from_env(required=True,variable="QEDGECHAIN_BACKUP_KEY_FILE")
    (create if a.operation=="create" else restore)(a.source,a.destination,c)

if __name__=="__main__":
    main()
