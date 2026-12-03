from edgechaindb.benchmarks.pq_research import crypto_trial,ledger_trial,summary

def test_paired_primitive_and_batch_ablation():
    classical=crypto_trial(1,0,"ed25519",64,2)
    pq=crypto_trial(1,0,"ml-dsa-65",64,2)
    assert classical["signature_bytes"]==64 and pq["signature_bytes"]==3309
    a=ledger_trial(1,0,1,False,8,16)
    b=ledger_trial(1,0,4,True,8,16)
    assert a["valid"] and b["valid"]
    assert a["records"]==b["records"]==8
    assert b["signature_bytes"]*4==a["signature_bytes"]
    assert b["wire_bytes"]<a["wire_bytes"]
    assert summary([a],["batch_size"],["records_s"],1)[0]["records_s_ci95_low"] is None
