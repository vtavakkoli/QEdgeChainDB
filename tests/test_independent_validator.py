import json
from edgechaindb.crypto import KeyPair
from edgechaindb.device import DeviceClient
from edgechaindb.ledger import EdgeChainLedger
from edgechaindb.store import Database
from edgechaindb.validator_node import durable_block_vote

def test_independent_quorum(tmp_path,monkeypatch):
    keys={str(i):KeyPair.generate() for i in range(4)}
    p=tmp_path/"members.json"
    p.write_text(json.dumps({n:k.public_bytes.hex() for n,k in keys.items()}))
    monkeypatch.setenv("QEDGECHAIN_VALIDATORS_FILE",str(p))
    monkeypatch.setenv("QEDGECHAIN_LEDGER_ID","test")
    monkeypatch.setenv("QEDGECHAIN_VALIDATOR_STATE",str(tmp_path/"vote0"))
    l=EdgeChainLedger(Database(tmp_path/"db"),quorum_threshold=3)
    for n,k in keys.items():l.register_authority(n,k.public_bytes)
    l.register_device("d",keys["0"].public_bytes)
    l.accept_event(DeviceClient("d",keys["0"]).create_event("reading",{"x":1}))
    block=l.propose_block("0",keys["0"])
    assert block["status"]=="proposed"
    for n in ("1","2"):
        sig=durable_block_vote(l,1,n,keys[n],tmp_path/("vote"+n))
        status=l.add_external_signature(1,n,sig)
    assert status=="finalized"
    assert l.verify_all()["valid"]
