from dataclasses import replace
import pytest
from edgechaindb.crypto import KeyPair, verify_signature, PUBLIC_KEY_BYTES, SIGNATURE_BYTES
from edgechaindb.device import DeviceClient
from edgechaindb.ledger import EdgeChainLedger
from edgechaindb.store import Database

def test_pq_signature_and_protocol(tmp_path):
    key = KeyPair.generate()
    sig = key.sign(b"test")
    assert len(key.public_bytes) == PUBLIC_KEY_BYTES == 1952
    assert len(sig) == SIGNATURE_BYTES == 3309
    assert verify_signature(key.public_bytes, sig, b"test")
    assert not verify_signature(key.public_bytes, sig, b"changed")
    assert not verify_signature(b"x" * 32, b"x" * 64, b"test")
    with pytest.raises(ValueError):
        KeyPair.from_private_bytes(b"x" * 32)
    ledger = EdgeChainLedger(Database(tmp_path / "pq.db"))
    ledger.register_device("device", key.public_bytes)
    event = DeviceClient("device", key).create_event("reading", {"value": 7})
    assert event.version == 2 and len(event.event_hash) == 48
    with pytest.raises(ValueError):
        ledger.accept_event(replace(event, version=1))
    with pytest.raises(ValueError):
        ledger.accept_event(replace(event, payload={"value": 8}))
    assert ledger.accept_event(event)["accepted"]
    authority = KeyPair.generate()
    ledger.register_authority("a", authority.public_bytes)
    ledger.propose_block("a", authority.private_key)
    assert ledger.verify_all()["valid"]

def test_encrypted_key_roundtrip(tmp_path, monkeypatch):
    password = tmp_path / "secret"
    password.write_bytes(b"high-entropy-test-fixture-not-a-production-password")
    monkeypatch.setenv("QEDGECHAIN_KEY_PASSWORD_FILE", str(password))
    target = tmp_path / "key"
    key = KeyPair.load_or_create(target)
    assert key.public_bytes == KeyPair.load_or_create(target).public_bytes
    assert target.read_bytes() != key.private_bytes
