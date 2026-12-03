from edgechaindb.batch_policy import BatchPolicy
from edgechaindb.benchmarks.batching_policy import study,workload

def test_adaptive_deadline_and_conservation():
    for kind in ("steady","sparse","bursty"):
        rows=workload(kind,12,100)
        adaptive=study(rows,"adaptive",128,100)
        baseline=study(rows,"fixed",1,100)
        assert adaptive["deadline_violations"]==0
        assert adaptive["signature_bytes"]<=baseline["signature_bytes"]
    p=BatchPolicy(100,8)
    r={"event_type":"x","device_time_ms":1,"payload":{}}
    assert p.push(r,1)==[]
    assert p.push(r,2,critical=True)[0]["records"]==[r,r]
