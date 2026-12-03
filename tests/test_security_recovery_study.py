from edgechaindb.benchmarks.security_recovery import run

def test_actual_security_recovery_cases():
    rows=run(0)
    assert len(rows)>=12
    assert all(r["pass"] for r in rows),rows
