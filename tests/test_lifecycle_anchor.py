from edgechaindb.crypto import KeyPair
from edgechaindb.store import Database
from edgechaindb.advanced_security import issue_identity,message
from edgechaindb.lifecycle import verify_lifecycle,sign_anchor,check_anchor
import pytest

def test_anchor_and_projection(tmp_path,monkeypatch):
    root,device,witness=[KeyPair.generate() for _ in range(3)]
    p=tmp_path/"root";p.write_bytes(root.public_bytes)
    monkeypatch.setenv("QEDGECHAIN_PKI_ROOT_PUBLIC_FILE",str(p))
    db=Database(tmp_path/"db")
    cert=issue_identity(root,"d",device.public_bytes,1,0,100)
    db.apply_device_certificate(cert,device.sign(message("possession",cert["body"])),1000)
    with db.connect() as c: heads=verify_lifecycle(c,root.public_bytes)
    b={"subject":"d","generation":1}
    db.revoke_device_certificate(b,root.sign(message("revocation",b)))
    with db.connect() as c: latest=verify_lifecycle(c,root.public_bytes)
    anchor=sign_anchor(witness,"ledger",latest)
    assert check_anchor(anchor,witness.public_bytes,"ledger",latest)
    assert not check_anchor(anchor,witness.public_bytes,"ledger",heads)
    with db.connect() as c:
        c.execute("UPDATE devices SET status='active'")
        with pytest.raises(ValueError):verify_lifecycle(c,root.public_bytes)
