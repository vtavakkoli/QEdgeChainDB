# Advanced security experimental components

The advanced_security module provides AES-256-GCM authenticated field envelopes, root-signed ML-DSA application certificates with proof of possession and persistent generation/revocation state, external checkpoint verification, fixed-membership quorum certificates and persistent anti-equivocation, signed record batches, and a signer interface for external hardware providers.

These are separately callable research components, not yet integrated into the existing ledger/API. Storage encryption does not yet cover SQLite, WAL, outbox or backups. The certificate format is application-specific CBOR, not X.509. Registry state needs external rollback protection. Checkpoints must be retained by an independent witness and the latest trusted anchor supplied by the verifier. Quorum certificates provide a safety primitive with fixed membership and honest durable signers; no networking, view change, full proposal validation or liveness protocol is provided. Batch signatures are not accepted by the v2 event API. Hardware-backed signing requires a real provider implementing the Signer protocol and compatible signing context. No hardware provider has been tested.

## Independent audit preparation

Review trust boundaries, key provisioning and entropy, nonce usage, database rollback, certificate replay and revocation, quorum intersection and durable vote state, malformed CBOR, resource limits, batch continuity and external witness availability. Require independent reviewers, reproducible test evidence, a remediation register and retesting before production use. No independent audit has been performed.

Run python -m pytest tests/test_advanced_security.py for adversarial regression cases. These are tests, not performance benchmarks.
