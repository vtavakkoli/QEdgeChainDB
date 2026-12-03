from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any
from .advanced_security import storage_cipher_from_env


class OutboxCorruptionError(RuntimeError):
    pass


class OutboxFullError(RuntimeError):
    pass


class DurableOutbox:
    """Small durable FIFO for already-signed device events.

    Events are persisted before network delivery. A duplicate response is safe:
    the gateway classifies the same signed event as an idempotent retry and the
    device then acknowledges it locally.

    ``max_items`` is optional for backward compatibility. When configured, an
    append at capacity fails closed with :class:`OutboxFullError`; existing
    entries are never evicted or overwritten. Loading an already over-capacity
    outbox is allowed so a device can drain durable state after an operator
    lowers the configured limit.
    """

    def __init__(self, path: str | Path, max_items: int | None = None) -> None:
        if max_items is not None and max_items < 1:
            raise ValueError("max_items must be positive when configured")
        self.path = Path(path)
        self.cipher = storage_cipher_from_env(variable="QEDGECHAIN_OUTBOX_KEY_FILE")
        self.max_items = max_items
        self._items: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = self.path.read_bytes()
            if self.cipher:
                raw = self.cipher.open(raw, ["outbox", str(self.path.resolve())])
            value = json.loads(raw)
        except Exception as exc:
            raise OutboxCorruptionError(f"cannot read {self.path}: {exc}") from exc
        if not isinstance(value, list):
            raise OutboxCorruptionError("outbox root must be a JSON list")
        previous: int | None = None
        for item in value:
            if not isinstance(item, dict):
                raise OutboxCorruptionError("outbox entries must be JSON objects")
            try:
                sequence = int(item["sequence"])
                bytes.fromhex(str(item["event_hash"]))
                bytes.fromhex(str(item["previous_event_hash"]))
                bytes.fromhex(str(item["signature"]))
            except Exception as exc:
                raise OutboxCorruptionError(f"invalid outbox entry: {exc}") from exc
            if previous is not None and sequence != previous + 1:
                raise OutboxCorruptionError("outbox sequences are not contiguous")
            previous = sequence
            self._items.append(dict(item))

    def _persist(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)

        raw = json.dumps(self._items, indent=2).encode("utf-8")
        if self.cipher:
            raw = self.cipher.seal(raw, ["outbox", str(self.path.resolve())])
        fd, tempname = tempfile.mkstemp(prefix=self.path.name+".",suffix=".tmp",dir=self.path.parent)
        temporary=Path(tempname)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        os.replace(temporary, self.path)

    def __len__(self) -> int:
        return len(self._items)

    @property
    def at_capacity(self) -> bool:
        return self.max_items is not None and len(self._items) >= self.max_items

    @property
    def remaining_capacity(self) -> int | None:
        if self.max_items is None:
            return None
        return max(0, self.max_items - len(self._items))

    def items(self) -> list[dict[str, Any]]:
        return [dict(item) for item in self._items]

    def append(self, event: dict[str, Any]) -> None:
        if self.at_capacity:
            raise OutboxFullError(
                f"outbox capacity {self.max_items} reached; refusing to evict durable events"
            )
        value = dict(event)
        sequence = int(value["sequence"])
        if self._items and sequence != int(self._items[-1]["sequence"]) + 1:
            raise OutboxCorruptionError("new event does not continue the outbox sequence")
        self._items.append(value)
        self._persist()

    def acknowledge(self, sequence: int) -> int:
        before = len(self._items)
        self._items = [item for item in self._items if int(item["sequence"]) > sequence]
        removed = before - len(self._items)
        self._persist()
        return removed

    def reconcile(self, gateway_sequence: int) -> int:
        removed = self.acknowledge(gateway_sequence)
        if self._items and int(self._items[0]["sequence"]) != gateway_sequence + 1:
            raise OutboxCorruptionError(
                "outbox does not begin at the next gateway sequence"
            )
        return removed

    def latest(self) -> dict[str, Any] | None:
        return dict(self._items[-1]) if self._items else None
