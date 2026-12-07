import random
import subprocess
from types import SimpleNamespace
import pytest
from fastapi.testclient import TestClient
from edgechaindb.api import create_app
from edgechaindb.crypto import KeyPair
from edgechaindb.device import DeviceClient
from edgechaindb.experiments import worker

def test_backoff_bounded_and_permanent_errors():
    rng=random.Random(3)
    assert .125 <= worker.retry_delay(1,rng) <= .25
    assert 2.5 <= worker.retry_delay(10000,rng) <= 5
    assert worker.retryable_status(503)
    assert worker.retryable_status(429)
    assert not worker.retryable_status(400)
    assert not worker.retryable_status(403)

def test_netem_failure_is_not_application_fallback(monkeypatch):
    def fail(*args,**kwargs):
        raise subprocess.CalledProcessError(2,args[0],stderr="Specified qdisc kind is unknown")
    monkeypatch.setattr(worker.subprocess,"run",fail)
    with pytest.raises(worker.NetworkSetupError,match="Specified qdisc kind is unknown"):
        worker._configure_packet_loss(5,"netem")
    assert worker._configure_packet_loss(5,"application")==("application",None)

def test_netem_readback_is_required(monkeypatch):
    monkeypatch.setattr(worker.subprocess,"run",lambda *a,**k:SimpleNamespace(stdout="qdisc noqueue"))
    with pytest.raises(RuntimeError,match="not installed"):
        worker._configure_packet_loss(5,"netem")
    monkeypatch.setattr(worker.subprocess,"run",lambda *a,**k:SimpleNamespace(stdout="qdisc netem 8001: root limit 1000 loss 5%"))
    assert worker._configure_packet_loss(5,"netem")[0]=="netem"
    with pytest.raises(RuntimeError,match="not installed"):
        worker._configure_packet_loss(1,"netem")

def test_async_receipt_and_recover_exact_proposal(tmp_path,monkeypatch):
    monkeypatch.setenv("QEDGECHAIN_LAB_MODE","1")
    monkeypatch.setenv("QEDGECHAIN_ASYNC_SEAL","1")
    kwargs={"database_path":str(tmp_path/"ledger.db"),"node_key_path":str(tmp_path/"node.key"),"node_id":"gateway","quorum_threshold":3,"authority_count":4,"batch_size":1}
    app=create_app(**kwargs)
    key=KeyPair.generate();device=DeviceClient("device",key)
    with TestClient(app) as c:
        assert c.post("/devices",json={"device_id":"device","public_key":key.public_bytes.hex()}).status_code==201
        response=c.post("/events",json=device.create_event("reading",{"n":1}).to_wire())
        assert response.status_code==202 and "block" not in response.json()
        assert c.get("/health").json()["finalized_events"]==0
        proposed=app.state.ledger.propose_block("gateway",app.state.node_key.private_key,max_events=1)
        assert proposed["status"]=="proposed"
    # Recreate the application using persisted storage and the same authority keys.
    restarted=create_app(**kwargs)
    assert restarted.state.background_seal_step()
    with TestClient(restarted) as c:
        health=c.get("/health").json()
        assert health["events"]==health["finalized_events"]==1
        assert health["open_proposal"] is None
        block=c.get("/blocks").json()[0]
        assert block["block_hash"]==proposed["block_hash"]
        assert block["signature_count"]==3
        assert c.get("/verify").json()["valid"]

def test_iptables_is_explicit_and_verified(monkeypatch):
    commands=[]
    def command(cmd,**kwargs):
        commands.append(cmd)
        return SimpleNamespace(stdout="-P OUTPUT ACCEPT\n-A OUTPUT -o eth0 -m statistic --mode random --probability 0.0500000000 -j DROP" if "-S" in cmd else "")
    monkeypatch.setattr(worker.subprocess,"run",command)
    mode,observed=worker._configure_packet_loss(5,"iptables")
    assert mode=="iptables" and "--probability" in observed
    assert "-I" in commands[0] and "-C" in commands[1] and "-S" in commands[2]
    with pytest.raises(worker.NetworkSetupError,match="not installed"):
        worker._configure_packet_loss(1,"iptables")
    with pytest.raises(ValueError,match="explicit"):
        worker._configure_packet_loss(5,"none")

def test_network_preflight_stops_before_workloads_and_records_error(tmp_path):
    import json
    from edgechaindb.experiments.docker_runtime import DynamicDockerExperiment
    from edgechaindb.experiments.model import ExecutionSettings
    removed=[]
    network=SimpleNamespace(name="probe-net",remove=lambda:removed.append("network"))
    class Container:
        def wait(self,**kwargs): return {"StatusCode":1}
        def logs(self,**kwargs): return b"tc: Specified qdisc kind is unknown"
        def remove(self,**kwargs): removed.append("worker")
    runtime=object.__new__(DynamicDockerExperiment)
    runtime.settings=ExecutionSettings(packet_loss_mode="netem")
    runtime.result_root=tmp_path
    calls=[]
    def run(*args,**kwargs):
        calls.append(kwargs)
        return Container()
    runtime.client=SimpleNamespace(networks=SimpleNamespace(create=lambda *a,**k:network),
                                   containers=SimpleNamespace(run=run))
    with pytest.raises(RuntimeError,match="Specified qdisc kind is unknown"):
        runtime.preflight_network([SimpleNamespace(packet_loss_percent=1),SimpleNamespace(packet_loss_percent=5)])
    evidence=json.loads((tmp_path/"network-preflight.json").read_text())
    assert evidence["status"]=="FAIL" and len(evidence["probes"])==1
    assert "Specified qdisc kind is unknown" in evidence["probes"][0]["output"]
    assert calls[0]["network"]=="probe-net" and calls[0]["cap_add"]==["NET_ADMIN","SETUID","SETGID"]
    assert removed==["worker","network"]
