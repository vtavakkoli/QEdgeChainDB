import sqlite3
import pytest
from edgechaindb.store import Database
from edgechaindb.device import DeviceClient
from edgechaindb.crypto import KeyPair
from edgechaindb.ledger import EdgeChainLedger
from edgechaindb.outbox import DurableOutbox

def test_encrypted_ledger_and_outbox(tmp_path, monkeypatch):
    keyfile=tmp_path/"secret"
    keyfile.write_bytes(b"k"*32)
    monkeypatch.setenv("QEDGECHAIN_STORAGE_KEY_FILE",str(keyfile))
    monkeypatch.setenv("QEDGECHAIN_OUTBOX_KEY_FILE",str(keyfile))
    p=tmp_path/"ledger.db"
    db=Database(p)
    ledger=EdgeChainLedger(db)
    key=KeyPair.generate()
    ledger.register_device("d",key.public_bytes)
    event=DeviceClient("d",key).create_event("reading",{"secret":"never-store-this-in-plaintext"})
    assert ledger.accept_event(event)["accepted"]
    assert ledger.accept_event(event)["duplicate"]
    assert ledger.verify_all()["valid"]
    assert db.device_activity()["d"]["payload_cbor"]
    with sqlite3.connect(p) as raw:
        payload,unsigned=raw.execute("select payload_cbor,unsigned_cbor from events").fetchone()
        assert payload.startswith(b"QE1") and unsigned.startswith(b"QE1")
        assert b"never-store-this-in-plaintext" not in payload+unsigned
    o=tmp_path/"outbox"
    box=DurableOutbox(o)
    box.append(event.to_wire())
    assert b"never-store-this-in-plaintext" not in o.read_bytes()
    assert len(DurableOutbox(o))==1
    monkeypatch.delenv("QEDGECHAIN_STORAGE_KEY_FILE")
    with pytest.raises(ValueError): Database(p)
