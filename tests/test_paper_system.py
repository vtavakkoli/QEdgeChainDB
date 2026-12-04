from edgechaindb.benchmarks.paper_system import trial

def test_live_http_encrypted_batch_restart(tmp_path):
    result=trial(tmp_path/"live",2,9,4,True,True,0)
    assert result["status"]=="PASS"
    assert result["finalized_logical_records"]==18
    assert result["duplicates"]==2
    assert result["envelopes"]<18
