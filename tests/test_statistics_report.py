from edgechaindb.benchmarks.statistics_report import analyze, describe

def test_paired_statistics_preserve_failed_attempts():
    rows=[]
    for r in range(5):
        for batch in (1,8):
            rows.append({"seed":"2026","rep":str(r),"devices":"5","records_per_device":"120","batch_size":str(batch),"encrypted":"True","crash":"False","authority_count":"4","threshold":"3","block_size":"16","status":"PASS","records_s":str(batch*10),"signature_bytes":str(800//batch)})
    a=analyze(rows)
    assert a["paired_comparisons"][0]["paired_speedup_or_reduction_ratio"]["records_s"]["median"]==8
    assert a["paired_comparisons"][0]["paired_speedup_or_reduction_ratio"]["records_s"]["bootstrap_95"]==[8,8]
    rows[-1]["status"]="FAIL";a=analyze(rows)
    assert a["failed"]==1
    assert a["paired_comparisons"][0]["paired_speedup_or_reduction_ratio"]["records_s"]["n"]==4
    assert describe([1,2,3])["bootstrap_95"] is None
