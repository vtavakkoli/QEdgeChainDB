from fastapi import FastAPI,Request
from fastapi.testclient import TestClient
from edgechaindb.security_gate import SecurityGate

def test_device_and_validator_scopes():
    app=FastAPI()
    @app.post("/events")
    def events(request:Request):return {"identity":request.state.device_principal}
    @app.post("/blocks/1/signatures")
    def votes(request:Request):return {"identity":request.state.validator_principal}
    app.add_middleware(SecurityGate,lab=False,admin=b"a"*32,reader=b"r"*32,devices={"d":b"d"*32},validators={"v":b"v"*32})
    c=TestClient(app)
    h=lambda x:{"Authorization":"Bearer "+x*32}
    assert c.post("/events",headers=h("d")).json()=={"identity":"d"}
    assert c.post("/blocks/1/signatures",headers=h("d")).status_code==403
    assert c.post("/blocks/1/signatures",headers=h("v")).json()=={"identity":"v"}
    assert c.post("/events",headers=h("v")).status_code==403
