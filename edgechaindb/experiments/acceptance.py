"""Paper campaign acceptance oracle, separate from workload generation."""
from ..ledger import EdgeChainLedger

def check_campaign(case,workers,health,verify,database,blocks,devices,proofs,requested_loss_mode=None):
    errors=[]
    def require(ok,label):
        if not ok:errors.append(label)
    total=case.events
    require(verify.get("valid") is True,"full ledger verification")
    require(not health.get("finalizer_error"),"no finalizer failure")
    require(database.get("quick_check")=="ok","SQLite quick_check")
    require(health.get("events")==total,"gateway event count")
    require(health.get("finalized_events")==total,"gateway finalized event count")
    require(health.get("pending_events")==0 and health.get("open_proposal") is None,"no pending or proposed events")
    require(health.get("blocks")==health.get("finalized_blocks")==len(blocks),"all blocks finalized")
    require(verify.get("events")==total,"verified event count")
    require(sum(b["event_count"] for b in blocks)==total,"block event count")
    require(all(b["status"]=="finalized" and b["quorum_threshold"]==case.threshold and b["signature_count"]>=case.threshold for b in blocks),"block quorum and finality")
    require(len(workers)==case.devices,"worker count")
    distribution=[total//case.devices+(i<total%case.devices) for i in range(case.devices)]
    expected={f"matrix-{case.case_key[:8]}-{i:03d}":n for i,n in enumerate(distribution,1)}
    by_device={d["device_id"]:d for d in devices}
    require(len(by_device)==len(devices),"duplicate device records")
    require({name for name,n in expected.items() if n>0} <= set(by_device) <= set(expected),"device enrollment set")
    require(len({w["device_id"] for w in workers})==len(workers) and set(w["device_id"] for w in workers)==set(expected),"worker identities")
    blocks_by_height={b["height"]:b for b in blocks}
    proof_count=0;expected_proof_count=0
    for w in workers:
        name=w["device_id"];n=expected.get(name,-1)
        if case.packet_loss_percent>0:
            mode=requested_loss_mode or w.get("requested_packet_loss_mode")
            if mode in {"netem","iptables"}:
                marker="netem" if mode=="netem" else "--probability"
                require(w.get("requested_packet_loss_mode")==mode and w.get("effective_packet_loss_mode")==mode and marker in str(w.get("packet_loss_note")),f"{name}: verified {mode} network-layer loss")
            elif mode=="application":
                require(w.get("effective_packet_loss_mode")=="application",f"{name}: application fault injection")
        require(w.get("status")=="PASS" and w.get("exit_code")==0,f"{name}: worker status")
        require(w.get("events_target")==w.get("events_generated")==w.get("events_delivered")==n and w.get("outbox_remaining")==0,f"{name}: source completeness")
        d=by_device.get(name)
        if n>0:
            require(d is not None and d["last_sequence"]==n and d["last_event_hash"]==w.get("source_tip"),f"{name}: source checkpoint")
        elif d is not None:
            require(d["last_sequence"]==0,f"{name}: empty checkpoint")
        samples=w.get("source_samples",{})
        required={str(i) for i in (1,(n+1)//2,n) if 1<=i<=n}
        require(set(samples)==required,f"{name}: source sample coverage")
        expected_proof_count+=len(required)
        for h in samples.values():
            p=proofs.get(h,{})
            b=blocks_by_height.get(p.get("block_height"),{})
            valid=(p.get("event_hash")==h and b.get("status")=="finalized" and p.get("block_hash")==b.get("block_hash") and p.get("merkle_root")==b.get("merkle_root") and EdgeChainLedger.verify_event_proof(p))
            require(valid,f"{name}: source Merkle proof {h}")
            proof_count+=int(valid)
    return {"passed":not errors,"errors":errors,"source_proofs_checked":proof_count,"source_proofs_expected":expected_proof_count,"finalized_events":health.get("finalized_events"),"sqlite_quick_check":database.get("quick_check")}
