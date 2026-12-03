"""Experimental security primitives. Explicit trust anchors; no implicit network trust."""
from dataclasses import dataclass
import os
import time
import sqlite3
from pathlib import Path
from typing import Protocol
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .canonical import dumps, loads
from .crypto import verify_signature, sha384, PUBLIC_KEY_BYTES

class Signer(Protocol):
    @property
    def public_bytes(self) -> bytes: ...
    def sign(self, message: bytes) -> bytes: ...

def message(domain, body):
    return dumps({"domain": "QEdgeChainDB/" + domain, "body": body})

class StorageCipher:
    """AES-256-GCM field envelopes; callers supply unique record/field context."""
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("AES-256 requires 32 bytes")
        self.aead = AESGCM(key)

    def seal(self, value, context):
        nonce = os.urandom(12)
        return b"QE1" + nonce + self.aead.encrypt(nonce, value, message("storage", context))

    def open(self, value, context):
        if not value.startswith(b"QE1") or len(value) < 31:
            raise ValueError("invalid encrypted envelope")
        return self.aead.decrypt(value[3:15], value[15:], message("storage", context))

def storage_cipher_from_env(*, required=False, variable="QEDGECHAIN_STORAGE_KEY_FILE"):
    path = os.getenv(variable)
    if not path:
        if required:
            raise RuntimeError(f"{variable} must name a protected 32-byte random key file")
        return None
    with open(path, "rb") as f:
        key = f.read(33)
    return StorageCipher(key)

def issue_identity(root, subject, public_key, generation, not_before, not_after):
    if not subject or len(public_key) != PUBLIC_KEY_BYTES or generation < 1 or not_before >= not_after:
        raise ValueError("invalid identity")
    body = dict(subject=subject, public_key=public_key, generation=generation,
                not_before=not_before, not_after=not_after)
    return {"body": body, "signature": root.sign(message("identity", body))}

class IdentityRegistry:
    """Persistent root-signed identity lifecycle, separate from legacy enrollment."""
    def __init__(self, path, root_public):
        self.path, self.root = str(path), root_public
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS identities(subject TEXT PRIMARY KEY, generation INTEGER, certificate BLOB, revoked INTEGER)")

    def apply(self, certificate, proof, now=None):
        b = certificate["body"]
        now = int(time.time()) if now is None else now
        if not verify_signature(self.root, certificate["signature"], message("identity", b)):
            raise ValueError("untrusted issuer")
        if not b["not_before"] <= now < b["not_after"] or b["generation"] < 1:
            raise ValueError("invalid certificate validity")
        if not verify_signature(b["public_key"], proof, message("possession", b)):
            raise ValueError("missing proof of possession")
        with sqlite3.connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT generation FROM identities WHERE subject=?", (b["subject"],)).fetchone()
            if b["generation"] != (row[0]+1 if row else 1):
                raise ValueError("invalid generation")
            db.execute("INSERT OR REPLACE INTO identities VALUES(?,?,?,0)", (b["subject"], b["generation"], dumps(certificate)))

    def revoke(self, body, signature):
        if not verify_signature(self.root, signature, message("revocation", body)):
            raise ValueError("invalid revocation")
        with sqlite3.connect(self.path) as db:
            if db.execute("UPDATE identities SET revoked=1 WHERE subject=? AND generation=?", (body["subject"],body["generation"])).rowcount != 1:
                raise ValueError("unknown generation")

    def resolve(self, subject, now=None):
        now = int(time.time()) if now is None else now
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT certificate, revoked FROM identities WHERE subject=?", (subject,)).fetchone()
        if not row or row[1]:
            raise ValueError("inactive identity")
        cert = loads(row[0]); b = cert["body"]
        if b["subject"] != subject or not b["not_before"] <= now < b["not_after"] or not verify_signature(self.root, cert["signature"], message("identity", b)):
            raise ValueError("invalid identity")
        return b["public_key"]

def checkpoint(witness, ledger_id, height, block_hash):
    if height < 1 or len(block_hash) != 48:
        raise ValueError("invalid checkpoint")
    b = dict(ledger=ledger_id, height=height, hash=block_hash)
    return {"body":b,"signature":witness.sign(message("checkpoint",b))}

def verify_checkpoint(anchor, witness_public, ledger_id, lookup):
    b = anchor["body"]
    return (b["ledger"] == ledger_id and b["height"] >= 1 and len(b["hash"]) == 48
            and verify_signature(witness_public, anchor["signature"], message("checkpoint",b))
            and lookup(b["height"]) == b["hash"])

class Quorum:
    """Fixed-membership, single-round Byzantine safety certificate, not full BFT liveness."""
    def __init__(self, members, ledger_id):
        self.members = dict(members)
        n = len(self.members)
        if n < 4 or len(set(self.members.values())) != n or any(len(k)!=PUBLIC_KEY_BYTES for k in self.members.values()):
            raise ValueError("invalid independent membership")
        self.threshold = (2*n)//3+1
        self.ledger_id = ledger_id
        self.membership = sha384(dumps(self.members))

    def proposal(self, height, previous, block_hash):
        if height < 1 or len(previous)!=48 or len(block_hash)!=48:
            raise ValueError("invalid proposal")
        return dict(ledger=self.ledger_id, membership=self.membership, height=height, previous=previous, hash=block_hash)

    def verify(self, body, votes):
        if body != self.proposal(body["height"],body["previous"],body["hash"]):
            return False
        return sum(1 for name,sig in votes.items() if name in self.members and verify_signature(self.members[name],sig,message("vote",body))) >= self.threshold

class Validator:
    """One signer per process; durable anti-equivocation. Validation callback is mandatory."""
    def __init__(self, path, signer, name, quorum, validate):
        if quorum.members.get(name) != signer.public_bytes:
            raise ValueError("wrong validator identity")
        self.path,self.signer,self.quorum,self.validate = str(path),signer,quorum,validate
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS votes(slot BLOB PRIMARY KEY, digest BLOB NOT NULL)")

    def vote(self, body):
        q=self.quorum
        if body != q.proposal(body["height"],body["previous"],body["hash"]) or not self.validate(body):
            raise ValueError("invalid proposal")
        slot=sha384(dumps([q.ledger_id,q.membership,body["height"]]))
        data=message("vote",body); digest=sha384(data)
        with sqlite3.connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT digest FROM votes WHERE slot=?",(slot,)).fetchone()
            if row and row[0]!=digest:
                raise ValueError("equivocation refused")
            db.execute("INSERT OR IGNORE INTO votes VALUES(?,?)",(slot,digest))
        return self.signer.sign(data)

def sign_batch(signer, device, first_sequence, records, previous):
    if not 1 <= len(records) <= 128 or first_sequence < 1 or len(previous)!=48:
        raise ValueError("invalid batch")
    b=dict(device=device,first=first_sequence,previous=previous,records=records)
    data=message("batch",b)
    if len(data)> 200000:
        raise ValueError("batch too large")
    return {"body":b,"signature":signer.sign(data)}

def verify_batch(public, batch, device, expected_sequence, previous):
    b=batch["body"]
    return (b["device"]==device and b["first"]==expected_sequence and b["previous"]==previous
            and 1<=len(b["records"])<=128 and len(message("batch",b))<=200000
            and verify_signature(public,batch["signature"],message("batch",b)))

def adaptive_batch_size(backlog, oldest_ms, deadline_ms, critical=False):
    if critical or oldest_ms>=deadline_ms:
        return 1
    return max(1,min(128,backlog))
