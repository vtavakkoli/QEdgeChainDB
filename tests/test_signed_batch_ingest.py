from fastapi.testclient import TestClient
from edgechaindb.api import create_app
from edgechaindb.crypto import KeyPair
from edgechaindb.device import DeviceClient

def test_single_signature_batch(tmp_path):
    api=create_app(database_path=str(tmp_path/"db"),node_key_path=str(tmp_path/"key"),node_id="gateway")
    c=TestClient(api)
    k=KeyPair.generate()
    assert c.post("/devices",json={"device_id":"d","public_key":k.public_bytes.hex()}).status_code==201
    d=DeviceClient("d",k)
    batch=d.create_signed_batch([{"event_type":"reading","device_time_ms":i,"payload":{"x":i}} for i in range(16)])
    wire=batch.to_wire()
    assert len(batch.signature)==3309
    import copy
    modified=copy.deepcopy(wire);modified["payload"]["records"][2]["payload"]["x"]=999
    assert c.post("/events/signed-batch",json=modified).status_code==400
    assert c.post("/events/signed-batch",json=wire).status_code==202
    assert c.post("/events/signed-batch",json=wire).json()["duplicate"]
    assert c.post("/events",json=d.create_event("reading",{"x":17}).to_wire()).status_code==202
    assert c.post("/blocks/seal").status_code==200
    assert c.get("/verify").json()["valid"]
