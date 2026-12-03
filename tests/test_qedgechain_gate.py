from fastapi import FastAPI
from fastapi.testclient import TestClient
from edgechaindb.security_gate import SecurityGate, MAX_BODY_BYTES

def test_security_gate():
    app = FastAPI()
    @app.get("/health")
    def health(): return {"status": "ok"}
    @app.get("/data")
    def read(): return {"value": 1}
    @app.post("/data")
    def write(): return {"ok": True}
    app.add_middleware(SecurityGate, lab=False, admin=b"a"*32, reader=b"r"*32)
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/data").status_code == 401
    assert client.get("/data", headers={"Authorization":"Bearer "+"r"*32}).status_code == 200
    assert client.post("/data", headers={"Authorization":"Bearer "+"r"*32}).status_code == 403
    assert client.post("/data", headers={"Authorization":"Bearer "+"a"*32}, content=b"x"*(MAX_BODY_BYTES+1)).status_code == 413
    assert client.post("/data", headers={"Authorization":"Bearer "+"a"*32}).status_code == 200
