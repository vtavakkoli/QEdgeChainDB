"""Deterministic deadline-aware batching policy, independent of network clocks.

The caller supplies monotonic timestamps and calls flush at the returned deadline.
No claim of a transport or finalization deadline is made.
"""
from collections import deque
from .canonical import dumps

class BatchPolicy:
    def __init__(self,deadline_ms=100,max_records=128,max_bytes=60000,mode="adaptive"):
        if deadline_ms<=0 or not 1<=max_records<=128 or not 1<=max_bytes<=60000 or mode not in ("fixed","adaptive"):
            raise ValueError("invalid batch policy")
        self.deadline_ms=deadline_ms;self.max_records=max_records;self.max_bytes=max_bytes;self.mode=mode
        self.queue=deque();self.last=None;self.gap=None;self.clock=0

    @property
    def next_deadline(self):
        return self.queue[0][0]+self.deadline_ms if self.queue else None

    def _emit(self,now):
        items=list(self.queue);self.queue.clear()
        return {"at_ms":now,"arrivals":[x[0] for x in items],"records":[x[1] for x in items]}

    def tick(self,now):
        if now<self.clock:raise ValueError("monotonic clock required")
        self.clock=now
        if self.queue and now>=self.next_deadline:return [self._emit(now)]
        return []

    def push(self,record,now,critical=False):
        if len(dumps({"records":[record]}))>self.max_bytes:raise ValueError("oversized record")
        emitted=self.tick(now)
        if self.last is not None:
            gap=now-self.last
            self.gap=gap if self.gap is None else .75*self.gap+.25*gap
        self.last=now
        if self.queue and len(dumps({"records":[x[1] for x in self.queue]+[record]}))>self.max_bytes:
            emitted.append(self._emit(now))
        self.queue.append((now,record))
        target=self.max_records
        if self.mode=="adaptive" and self.gap is not None and self.gap>0:
            # Expected arrivals during a fraction of the allowed residence time.
            target=min(target,max(1,int(.75*self.deadline_ms/self.gap)+1))
        if critical or len(self.queue)>=target:emitted.append(self._emit(now))
        return emitted
