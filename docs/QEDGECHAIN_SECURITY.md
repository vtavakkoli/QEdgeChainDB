# QEdgeChainDB v2 security profile

> Historical v0.1 profile. See [advanced security guide](ADVANCED_SECURITY.md) for newer integration details and limitations.

## Implemented design

- FIPS 204 ML-DSA-65 signatures for device events and authority votes, with a protocol signing context.
- SHA-384 domain-separated event and block commitments; Merkle leaf and node domain separation.
- Protocol version 2; 48-byte hashes; 1,952-byte public keys and 3,309-byte signatures; no v1 downgrade path.
- Versioned seed files in explicit lab mode only. Password-protected PKCS#8 keys outside lab mode. Use owner-only file permissions and a secret manager.
- Distinct read and administrator tokens, constant-time comparison, request body cap of 256 KiB, Docker controls disabled outside lab mode.
- Legacy ledger format rejection and duplicate authority-key detection when proposing and verifying blocks.

## Required configuration outside the lab

Set QEDGECHAIN_KEY_PASSWORD_FILE, QEDGECHAIN_ADMIN_TOKEN_FILE and QEDGECHAIN_READ_TOKEN_FILE to separate protected files containing independently generated high-entropy secrets of at least 32 bytes. Keep QEDGECHAIN_LAB_MODE unset. Use fresh database and key paths. Run only on a trusted network behind a TLS reverse proxy; do not expose the HTTP listener or mount the Docker socket. This is a research configuration, not a production recommendation.

## Explicit limitations

Current transport is ordinary HTTP unless protected externally. PQ TLS/ML-KEM, mTLS, database encryption, per-device authorization, revocation/rotation, HSM, external checkpoint witnesses, rate limiting, independent validator processes and Byzantine agreement are not implemented. Co-located authority keys do not provide independent fault tolerance. API token access is coarse-grained. The lab stack intentionally disables token checks and allows plaintext seed files; Docker orchestration uses a privileged socket. It must remain isolated.

The legacy database cannot be re-signed into a trustworthy PQ history automatically. Preserve an independently verified upstream snapshot and establish new PQ genesis/checkpoints through an explicit migration ceremony.

## Testing

Run the full regression suite, including test_qedgechain_security.py and test_qedgechain_gate.py, under a supported cryptographic runtime. Verify test results on CI before relying on the implementation. Evaluate malformed requests, tampering, replay, duplicate signer identities, corrupted key files, wrong credentials and recovery. No claims of independent audit, measured PQ performance, or certification are made.
