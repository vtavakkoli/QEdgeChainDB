"""Fail-closed local external signer adapter; provider is independently deployed."""
import json
import os
import socket
from pathlib import Path
from .crypto import KeyPair, PUBLIC_KEY_BYTES, SIGN_CONTEXT, verify_signature

class SocketSigner:
    def __init__(self,path,public):
        if len(public)!=PUBLIC_KEY_BYTES:
            raise ValueError("invalid signer public key")
        self.path,self.public_bytes=str(path),public

    @property
    def private_key(self):
        return self

    def sign(self,message):
        if len(message)>256*1024:
            raise ValueError("message too large")
        request=json.dumps({"algorithm":"ML-DSA-65","context":SIGN_CONTEXT.hex(),"message":message.hex()}).encode()+b"\n"
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(10)
            conn.connect(self.path)
            conn.sendall(request)
            with conn.makefile("rb") as stream:
                raw=stream.readline(10000)
        if not raw.endswith(b"\n"):
            raise ValueError("truncated signer response")
        sig=bytes.fromhex(json.loads(raw)["signature"])
        if not verify_signature(self.public_bytes,sig,message):
            raise ValueError("provider returned invalid signature")
        return sig

def configured_signer(key_path):
    sock=os.getenv("QEDGECHAIN_SIGNER_SOCKET")
    public=os.getenv("QEDGECHAIN_SIGNER_PUBLIC_FILE")
    if sock or public:
        if not sock or not public:
            raise ValueError("both external signer settings required")
        return SocketSigner(sock,Path(public).read_bytes())
    return KeyPair.load_or_create(key_path)
