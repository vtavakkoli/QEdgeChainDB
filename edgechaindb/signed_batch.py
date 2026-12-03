"""Single-device signed batch envelope, not multi-signer signature aggregation."""
from .canonical import dumps

def validate_records(payload):
    if not isinstance(payload,dict) or set(payload)!={"records"}:
        raise ValueError("invalid batch payload")
    records=payload["records"]
    if not isinstance(records,list) or not 1<=len(records)<=128:
        raise ValueError("batch requires 1..128 records")
    for record in records:
        if not isinstance(record,dict) or set(record)!={"event_type","device_time_ms","payload"}:
            raise ValueError("invalid batch record")
        if not isinstance(record["event_type"],str) or not 1<=len(record["event_type"])<=128 or record["event_type"].startswith("qedge:"):
            raise ValueError("invalid record type")
        if type(record["device_time_ms"]) is not int or record["device_time_ms"]<0 or not isinstance(record["payload"],dict):
            raise ValueError("invalid record time or payload")
    if len(dumps(payload))>60000:
        raise ValueError("batch canonical payload exceeds limit")
    return len(records)
