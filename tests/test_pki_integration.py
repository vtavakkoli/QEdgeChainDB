import pytest
from edgechaindb.crypto import KeyPair
from edgechaindb.advanced_security import issue_identity,message
from edgechaindb.store import Database
from edgechaindb.ledger import EdgeChainLedger
from edgechaindb.device import DeviceClient

def test_pki_rotation_preserves_history(tmp_path,monkeypatch):
    import time
    root,old,new=[KeyPair.generate() for _ in range(3)]
    p=tmp_path/"root";p.write_bytes(root.public_bytes)
    monkeypatch.setenv("QEDGECHAIN_PKI_ROOT_PUBLIC_FILE",str(p))
    db=Database(tmp_path/"ledger");ledger=EdgeChainLedger(db)
    with pytest.raises(ValueError): ledger.register_device("d",old.public_bytes)
    now=int(time.time())
    def install(key,gen):
        cert=issue_identity(root,"d",key.public_bytes,gen,now-30,now+300)
        return db.apply_device_certificate(cert,key.sign(message("possession",cert["body"])),now*1000)
    install(old,1)
    first=DeviceClient("d",old).create_event("reading",{"x":1})
    ledger.accept_event(first)
    install(new,2)
    d=DeviceClient("d",new);d.restore(1,first.event_hash)
    second=d.create_event("reading",{"x":2});ledger.accept_event(second)
    assert ledger.verify_all()["valid"]
    b={"subject":"d","generation":2}
    db.revoke_device_certificate(b,root.sign(message("revocation",b)))
    with pytest.raises(ValueError): ledger.accept_event(d.create_event("reading",{"x":3}))
    assert ledger.verify_all()["valid"]
