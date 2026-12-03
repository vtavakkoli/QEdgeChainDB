import pytest
from edgechaindb.crypto import KeyPair,sha384
from edgechaindb.bft import Committee,Replica,timeout_seconds

def test_leader_failure_and_prepared_value(tmp_path):
    keys={str(i):KeyPair.generate() for i in range(4)}
    c=Committee({n:k.public_bytes for n,k in keys.items()},"ledger",1)
    def node(n):return Replica(tmp_path/n,c,n,keys[n],lambda value:value in (b"A",b"B"))
    nodes={n:node(n) for n in keys}
    # View zero leader proposes A and a quorum prepares; only one replica
    # reaches prepared state before the leader stops responding.
    p=nodes["0"].propose(0,b"A",[])
    prepares=[nodes[n].prepare(p) for n in ("0","1","2")]
    nodes["1"].commit(0,sha384(b"A"),prepares)
    changes=[nodes[n].change_view(1) for n in ("1","2","3")]
    with pytest.raises(ValueError):nodes["1"].propose(1,b"B",changes)
    p=nodes["1"].propose(1,b"A",changes)
    votes=[nodes[n].prepare(p) for n in ("1","2","3")]
    commits=[nodes[n].commit(1,sha384(b"A"),votes) for n in ("1","2","3")]
    assert node("2").decide(1,b"A",commits)==sha384(b"A")
    assert nodes["0"].decide(1,b"A",commits)==sha384(b"A")
    with pytest.raises(ValueError):nodes["3"].decide(1,b"B",commits)
    assert timeout_seconds(3)>timeout_seconds(0)

def test_silent_initial_leader_and_duplicate_votes(tmp_path):
    keys={str(i):KeyPair.generate() for i in range(4)}
    c=Committee({n:k.public_bytes for n,k in keys.items()},"ledger",2)
    nodes={n:Replica(tmp_path/n,c,n,k,lambda v:v==b"ok") for n,k in keys.items()}
    changes=[nodes[n].change_view(1) for n in ("1","2","3")]
    p=nodes["1"].propose(1,b"ok",changes)
    votes=[nodes[n].prepare(p) for n in ("1","2","3")]
    with pytest.raises(ValueError):nodes["1"].commit(1,sha384(b"ok"),[votes[0]]*3)
    commits=[nodes[n].commit(1,sha384(b"ok"),votes) for n in ("1","2","3")]
    assert nodes["2"].decide(1,b"ok",commits)==sha384(b"ok")
