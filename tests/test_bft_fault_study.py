from edgechaindb.benchmarks.bft_faults import exercise,quorum_model

def test_reference_fault_schedules():
    for s in ("silent-leader","prepared-recovery","partition","tampered-vote"):
        assert exercise(4,s,2026)["passed"]
    assert quorum_model(7)["minimum_intersection"]==3
