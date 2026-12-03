# Security assurance extensions

**Research status:** experimental. These changes do not claim a complete independently verified distributed consensus system, full production deployment, or a completed independent audit.

## View changes and finality
The bft module implements a fixed-membership single-slot PBFT-style reference protocol (n=3f+1, 2f+1 quorum). It includes deterministic rotating leaders, signed proposals, prepare and commit certificates, durable anti-equivocation, quorum view-change messages carrying prepared certificates, highest-prepared-value selection and durable decisions. Test leader failure, insufficient quorum, tampered votes and restart. The timeout helper proposes bounded exponential backoff; actual distributed timers and network scheduling are external. The safety/liveness properties are not formally verified. Eventual synchrony, authentic channels, honest durable state, fair proposal delivery and at most f Byzantine nodes are required assumptions for a future liveness proof. This engine is NOT wired into the live ledger finality path. Before replacing existing fixed-quorum voting, implement network transport, retransmission, timeout coordination, state transfer, replicated application and multi-height recovery; independently review/prove safety and conditional liveness. Never promise liveness in an asynchronous partition.

## Signed batch ingestion
DeviceClient.create_signed_batch(records) constructs a v2 SignedEvent with reserved type qedge:signed-batch:v1. Each record has event_type, device_time_ms and payload. The ordered records are signed as one envelope; one signature and one chain sequence per batch of up to 128 records and 60,000 canonical payload bytes. Submit event.to_wire() to POST /events/signed-batch or /events with the device-scoped token. Existing event signature, replay, encryption and Merkle paths apply. The inclusion proof authenticates the whole batch; a record is identified by its envelope hash and array index. This is same-signer amortization, not cryptographic aggregation of independent ML-DSA signatures. Preserve the original signed envelope when exporting individual records.

## Lifecycle witness
Every successful certificate issuance/rotation and revocation atomically appends a hash-linked record to lifecycle_log. Replay verifies root signatures, possession proofs, generations and the projected certificate/device state. For new PKI databases run the independent operator:
`python -m edgechaindb.lifecycle_witness --snapshot candidate.db --key witness.key --anchor lifecycle.cbor`.
Supply the pinned witness key and latest trusted lifecycle.cbor via QEDGECHAIN_PKI_WITNESS_PUBLIC_FILE and QEDGECHAIN_PKI_ANCHOR_FILE, plus QEDGECHAIN_LEDGER_ID. Startup, mutation and verification check the supplied anchor when configured. Retain the newest anchor independently; rollback newer than the anchor is not detected, and malicious modifications before witnessing are not prevented. Serialize independent witness invocations and protect witness state. Pre-existing nonempty PKI histories require an explicit independently verified migration; they are rejected rather than silently trusted.

## Full live-volume encryption (operator provisioned)
Provision a dedicated Linux LUKS2 volume with AES-XTS-plain64 and 512-bit total XTS key (two AES-256 keys) using your approved infrastructure. Do not format existing devices or keep keys alongside data. Mount at /srv/qedgechain, place all database/WAL, outbox, validator state, checkpoint caches, keys and temporary/result directories on encrypted volumes as appropriate. Independently encrypt swap, OS logs, backups and any other sensitive paths; XTS provides confidentiality, not authentication. Use existing GCM record envelopes for integrity. The read-only gate verifies the mapped volume using findmnt/cryptsetup:
`sudo /opt/qedgechain/venv/bin/python -m edgechaindb.deployment_checks volume /srv/qedgechain`.
Adapt deploy/qedgechain-gateway.service for the gateway. The service requires the mount and runs the root preflight; do not make plaintext paths writable to the service. Ensure path symlinks, submounts, separate device/validator hosts and backup locations are also checked. This is not a provisioned encrypted volume, and the automated tests simulate command outputs.

## TLS validation
Use deploy/nginx-pq.conf on a trusted host with OpenSSL 3.5+ and an appropriate certificate chain. Check the real endpoint:
`python -m edgechaindb.deployment_checks tls --host qedge.example.com --port 443 --ca trusted-ca.pem`.
The probe verifies hostname and certificate chain, forces TLS 1.3, X25519MLKEM768 and AES-256-GCM, then requires explicit rejection of a classical-only handshake. It does not by itself prove a PQ certificate chain. For a reproducible loopback deployment with an ephemeral ML-DSA-65 certificate, run scripts/test_hybrid_tls_lab.sh on an appropriate nginx/OpenSSL host. No public production endpoint has been verified.

## Hardware signing validation
Run `python -m edgechaindb.deployment_checks signer --socket /run/qedge/signer.sock --public validator.pub --trials 10` against your actual ML-DSA-capable signer provider. This checks fresh challenge signatures and altered-message rejection; it does not prove private key non-exportability, device identity or hardware attestation. Obtain the vendor-specific signed attestation, chain of trust, key-policy evidence and independently verify those against a trusted root. No hardware provider has been connected or tested here.

## Independent external security audit
Use SECURITY_AUDIT_CHECKLIST.md and the precise reviewed commit, threat model, deployment evidence and regression/benchmark logs as the audit packet. Engage a qualified independent reviewer; require written findings, scope, reproducibility, remediation and independent retest. Neither this implementation nor CI results constitute an audit. No independent audit has been performed.
