# Local TLS smoke-test evidence

Executed 2026-12-03 in an isolated development container using nginx 1.26.3 (running with OpenSSL 3.5.5) and an ephemeral self-signed ML-DSA-65 certificate trusted by the local client. The loopback server returned a static response; this was not a public gateway or production deployment.

Observed positive handshake:
```
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=qedge.test
Signature type: mldsa65
Verification: OK
Verified peername: qedge.test
Negotiated TLS1.3 group: X25519MLKEM768
```
Classical-only X25519 offer: TLS alert handshake failure (alert 40), process exit 1.

Reproduce with scripts/test_hybrid_tls_lab.sh on a compatible development host. The local smoke-test evidence does not establish production transport security, public trust or independent audit.
