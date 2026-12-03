"""Initial API boundary. Use an authenticated TLS reverse proxy in production."""
from __future__ import annotations
import hmac
import json
import re
import os
from pathlib import Path
from starlette.responses import JSONResponse

MAX_BODY_BYTES = 256 * 1024


def _secret(name: str) -> bytes:
    path = os.getenv(name)
    if not path:
        raise RuntimeError(f"missing {name}")
    token = Path(path).read_bytes().strip()
    if len(token) < 32 or any(c < 33 or c > 126 for c in token):
        raise ValueError(f"{name} requires a high-entropy ASCII token (at least 32 bytes)")
    return token


class SecurityGate:
    def __init__(self, app, *, lab: bool, admin: bytes = b"", reader: bytes = b"", devices=None, validators=None):
        self.app, self.lab, self.admin, self.reader = app, lab, admin, reader
        self.devices, self.validators = devices or {}, validators or {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"].rstrip("/") or "/"
        method = scope["method"]
        headers = scope.get("headers", [])

        async def reject(status, message):
            await JSONResponse({"detail": message}, status_code=status)(scope, receive, send)

        if not self.lab:
            if path.startswith("/cluster/"):
                return await reject(403, "cluster-control endpoints disabled")
            if not (method == "GET" and path == "/health"):
                tokens = [v for k, v in headers if k.lower() == b"authorization"]
                token = tokens[0][7:] if len(tokens) == 1 and tokens[0].startswith(b"Bearer ") else b""
                admin_ok = hmac.compare_digest(token, self.admin)
                read_ok = hmac.compare_digest(token, self.reader)
                device = next((name for name,secret in self.devices.items() if hmac.compare_digest(token,secret)),None)
                validator = next((name for name,secret in self.validators.items() if hmac.compare_digest(token,secret)),None)
                if admin_ok:
                    pass
                elif device is not None:
                    if not ((method=="POST" and path in ("/events","/events/batch","/events/signed-batch")) or (method=="GET" and path==f"/devices/{device}/checkpoint")):
                        return await reject(403,"device scope violation")
                    scope.setdefault("state",{})["device_principal"]=device
                elif validator is not None:
                    if method!="POST" or not re.fullmatch(r"/blocks/[0-9]+/signatures",path):
                        return await reject(403,"validator scope violation")
                    scope.setdefault("state",{})["validator_principal"]=validator
                elif read_ok:
                    if method not in ("GET","HEAD"):
                        return await reject(403,"administrator permission required")
                else:
                    return await reject(401,"authentication required")
        lengths = [v for k, v in headers if k.lower() == b"content-length"]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                return await reject(400, "invalid content length")
            if int(lengths[0]) > MAX_BODY_BYTES:
                return await reject(413, "request too large")
        if method not in ("GET", "HEAD"):
            body = bytearray()
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                body.extend(msg.get("body", b""))
                if len(body) > MAX_BODY_BYTES:
                    return await reject(413, "request too large")
                if not msg.get("more_body", False):
                    break
            delivered = False
            original_receive = receive
            async def receive():
                nonlocal delivered
                if delivered:
                    return await original_receive()
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
        return await self.app(scope, receive, send)


def _token_map(variable):
    path=os.getenv(variable)
    if not path:
        return {}
    raw=json.loads(Path(path).read_text())
    result={}
    for name,value in raw.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",name) or not isinstance(value,str):
            raise ValueError("invalid scoped identity")
        token=value.encode("ascii")
        if len(token)<32 or any(c<33 or c>126 for c in token):
            raise ValueError("invalid scoped token")
        result[name]=token
    return result

def install_security_gate(app):
    lab = os.getenv("QEDGECHAIN_LAB_MODE") == "1"
    if lab:
        app.add_middleware(SecurityGate, lab=True)
    else:
        admin = _secret("QEDGECHAIN_ADMIN_TOKEN_FILE")
        reader = _secret("QEDGECHAIN_READ_TOKEN_FILE")
        if hmac.compare_digest(admin, reader):
            raise ValueError("administrator and read-only tokens must differ")
        devices=_token_map("QEDGECHAIN_DEVICE_TOKENS_FILE")
        validators=_token_map("QEDGECHAIN_VALIDATOR_TOKENS_FILE")
        secrets=[admin,reader,*devices.values(),*validators.values()]
        if len(set(secrets))!=len(secrets):
            raise ValueError("scoped tokens must be distinct")
        app.add_middleware(SecurityGate, lab=False, admin=admin, reader=reader,devices=devices,validators=validators)
