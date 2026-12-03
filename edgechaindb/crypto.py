"""QEdgeChainDB v2 cryptographic profile. No legacy signature fallback."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey, MLDSA65PublicKey,
)

HASH_BYTES = 48
PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
PROTOCOL_VERSION = 2
_KEY_MAGIC = b"QEDGECHAIN-MLDSA65-SEED-v2\x00"
_ENCRYPTED_MAGIC = b"QEDGECHAIN-MLDSA65-PKCS8-v2\x00"
SIGN_CONTEXT = b"QEdgeChainDB/v2"


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def key_id(public_key: bytes) -> str:
    if len(public_key) != PUBLIC_KEY_BYTES:
        raise ValueError("invalid ML-DSA-65 public key length")
    return sha384(b"QEdgeChainDB:key:v2\x00" + public_key).hex()


def verify_signature(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, SIGN_CONTEXT)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _password() -> bytes | None:
    name = os.getenv("QEDGECHAIN_KEY_PASSWORD_FILE")
    if not name:
        return None
    value = Path(name).read_bytes().rstrip(b"\r\n")
    if len(value) < 32:
        raise ValueError("key password file must contain at least 32 bytes of high-entropy secret")
    return value


@dataclass(frozen=True)
class KeyPair:
    _key: MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(MLDSA65PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "KeyPair":
        if not raw.startswith(_KEY_MAGIC) or len(raw) != len(_KEY_MAGIC) + 32:
            raise ValueError("invalid versioned ML-DSA-65 seed")
        return cls(MLDSA65PrivateKey.from_seed_bytes(raw[len(_KEY_MAGIC):]))

    @property
    def public_bytes(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    @property
    def private_bytes(self) -> bytes:
        return _KEY_MAGIC + self._key.private_bytes_raw()

    @property
    def private_key(self) -> "KeyPair":
        return self

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message, SIGN_CONTEXT)

    @classmethod
    def load_or_create(cls, path: str | Path) -> "KeyPair":
        target = Path(path)
        password = _password()
        if password is None and os.getenv("QEDGECHAIN_LAB_MODE") != "1":
            raise RuntimeError("set QEDGECHAIN_KEY_PASSWORD_FILE, or explicitly enable lab mode")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
                    raise ValueError("key file must be a regular file with owner-only permissions")
                raw = handle.read(65537)
            if len(raw) > 65536:
                raise ValueError("oversized key file")
            if raw.startswith(_ENCRYPTED_MAGIC):
                if password is None:
                    raise ValueError("encrypted key requires its password file")
                key = serialization.load_der_private_key(raw[len(_ENCRYPTED_MAGIC):], password)
                if not isinstance(key, MLDSA65PrivateKey):
                    raise ValueError("unexpected key algorithm")
                return cls(key)
            if password is not None:
                raise ValueError("refusing unencrypted key in encrypted-key mode; rotate explicitly")
            return cls.from_private_bytes(raw)
        pair = cls.generate()
        raw = pair.private_bytes if password is None else _ENCRYPTED_MAGIC + pair._key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return pair
