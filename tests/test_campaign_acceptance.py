from copy import deepcopy
from edgechaindb.experiments.acceptance import check_campaign
from edgechaindb.experiments.model import ExperimentCase
from edgechaindb.merkle import root

def test_paper_acceptance_rejects_false_success():
    c=ExperimentCase(devices=1,events=1,block_size=1,authorities=1,threshold=1,packet_loss_percent=0,outage_seconds=0,repetition=1)
    name=f"matrix-{c.case_key[:8]}-001";h=(b"x"*48).hex();r=root([bytes.fromhex(h)]).hex()
    args=[c,[{"device_id":name,"status":"PASS","exit_code":0,"events_target":1,"events_generated":1,"events_delivered":1,"outbox_remaining":0,"source_tip":h,"source_samples":{"1":h}}],
          {"events":1,"finalized_events":1,"pending_events":0,"open_proposal":None,"blocks":1,"finalized_blocks":1},
          {"valid":True,"events":1},{"quick_check":"ok"},
          [{"height":1,"event_count":1,"status":"finalized","quorum_threshold":1,"signature_count":1,"block_hash":"b","merkle_root":r}],
          [{"device_id":name,"last_sequence":1,"last_event_hash":h}],
          {h:{"event_hash":h,"block_height":1,"block_hash":"b","merkle_root":r,"proof":[]}}]
    assert check_campaign(*args)["passed"]
    for i,k,v in [(2,"finalized_events",0),(4,"quick_check","bad"),(3,"valid",False)]:
        a=deepcopy(args);a[i][k]=v;assert not check_campaign(*a)["passed"]
    a=deepcopy(args);a[6][0]["last_event_hash"]="wrong";assert not check_campaign(*a)["passed"]
    a=deepcopy(args);a[7][h]["merkle_root"]="00"*48;assert not check_campaign(*a)["passed"]


def test_zero_event_devices_may_be_partially_enrolled():
    c=ExperimentCase(devices=3,events=1,block_size=1,authorities=1,threshold=1,packet_loss_percent=0,outage_seconds=0,repetition=1)
    names=[f"matrix-{c.case_key[:8]}-{i:03d}" for i in range(1,4)]
    h=(b"x"*48).hex();r=root([bytes.fromhex(h)]).hex()
    workers=[{"device_id":name,"status":"PASS","exit_code":0,"events_target":int(i==0),"events_generated":int(i==0),"events_delivered":int(i==0),"outbox_remaining":0,"source_tip":h if i==0 else None,"source_samples":{"1":h} if i==0 else {}} for i,name in enumerate(names)]
    assert check_campaign(c,workers,{"events":1,"finalized_events":1,"pending_events":0,"open_proposal":None,"blocks":1,"finalized_blocks":1},{"valid":True,"events":1},{"quick_check":"ok"},[{"height":1,"event_count":1,"status":"finalized","quorum_threshold":1,"signature_count":1,"block_hash":"b","merkle_root":r}],[{"device_id":names[0],"last_sequence":1,"last_event_hash":h},{"device_id":names[1],"last_sequence":0,"last_event_hash":"00"*48}],{h:{"event_hash":h,"block_height":1,"block_hash":"b","merkle_root":r,"proof":[]}})["passed"]
