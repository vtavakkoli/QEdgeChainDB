import pytest
from cryptography.exceptions import InvalidTag
from edgechaindb.crypto import KeyPair
from edgechaindb.advanced_security import *

def test_storage_tamper():
    c=StorageCipher(b"k"*32)
    e=c.seal(b"secret",["event","payload"])
    assert b"secret" not in e
    assert c.open(e,["event","payload"])==b"secret"
    with pytest.raises(InvalidTag): c.open(e,["other","payload"])
    with pytest.raises(InvalidTag): c.open(e[:-1]+bytes([e[-1]^1]),["event","payload"])

def test_identity_lifecycle(tmp_path):
    root,device,new=KeyPair.generate(),KeyPair.generate(),KeyPair.generate()
    r=IdentityRegistry(tmp_path/"identity.db",root.public_bytes)
    for generation,key in [(1,device),(2,new)]:
        c=issue_identity(root,"d",key.public_bytes,generation,0,100)
        p=key.sign(message("possession",c["body"]))
        r.apply(c,p,now=10)
        assert r.resolve("d",now=10)==key.public_bytes
        with pytest.raises(ValueError): r.apply(c,p,now=10)
    b=dict(subject="d",generation=2)
    r.revoke(b,root.sign(message("revocation",b)))
    with pytest.raises(ValueError): r.resolve("d",now=10)

def test_quorum_checkpoint_batch(tmp_path):
    keys={str(i):KeyPair.generate() for i in range(4)}
    q=Quorum({n:k.public_bytes for n,k in keys.items()},"ledger")
    b=q.proposal(1,b"0"*48,b"1"*48)
    nodes={n:Validator(tmp_path/n,k,n,q,lambda body: True) for n,k in keys.items()}
    votes={n:v.vote(b) for n,v in nodes.items()}
    assert q.verify(b,votes)
    assert not q.verify(b,dict(list(votes.items())[:2]))
    with pytest.raises(ValueError): nodes["0"].vote(q.proposal(1,b"0"*48,b"2"*48))
    k=keys["0"]; a=checkpoint(k,"ledger",1,b"1"*48)
    assert verify_checkpoint(a,k.public_bytes,"ledger",lambda h:b"1"*48)
    assert not verify_checkpoint(a,k.public_bytes,"ledger",lambda h:None)
    batch=sign_batch(k,"d",1,[{"value":7}],b"0"*48)
    assert verify_batch(k.public_bytes,batch,"d",1,b"0"*48)
    batch["body"]["records"][0]["value"]=8
    assert not verify_batch(k.public_bytes,batch,"d",1,b"0"*48)
