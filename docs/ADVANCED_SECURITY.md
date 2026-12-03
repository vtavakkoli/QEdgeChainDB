# Advanced security integration (experimental)

See the [security assurance extensions](SECURITY_ASSURANCE.md) for later capabilities and remaining limitations.

## Configuration
Use a new database, fresh identities and independent secret files. The lab Compose remains deliberately insecure; never publish its ports or Docker socket. Non-lab gateway requires:
- QEDGECHAIN_STORAGE_KEY_FILE: raw 32 random bytes, distinct per database.
- QEDGECHAIN_KEY_PASSWORD_FILE: high-entropy secret for software signing keys, or QEDGECHAIN_SIGNER_SOCKET and QEDGECHAIN_SIGNER_PUBLIC_FILE for a local external signer.
- QEDGECHAIN_PKI_ROOT_PUBLIC_FILE: pinned raw ML-DSA-65 root public key.
- QEDGECHAIN_VALIDATORS_FILE: JSON mapping at least four distinct validator names to hex ML-DSA public keys. Gateway possesses only its own signer; threshold is strictly greater than 2/3.
- QEDGECHAIN_LEDGER_ID and QEDGECHAIN_VALIDATOR_STATE: unique ledger identifier and durable local anti-equivocation SQLite file.
- QEDGECHAIN_ADMIN_TOKEN_FILE, QEDGECHAIN_READ_TOKEN_FILE and optional QEDGECHAIN_DEVICE_TOKENS_FILE / QEDGECHAIN_VALIDATOR_TOKENS_FILE (JSON identity-to-random-token maps).
- QEDGECHAIN_WITNESS_PUBLIC_FILE and QEDGECHAIN_CHECKPOINT_FILE: pinned independent witness key and latest trusted CBOR checkpoint, supplied together.
- QEDGECHAIN_OUTBOX_KEY_FILE and QEDGECHAIN_DEVICE_TOKEN_FILE on each device; use separate keys per device.

The certificate endpoint accepts canonical CBOR hex and possession signature hex, produced by issue_identity() and signing message("possession", certificate["body"]). Rotate by issuing the next generation; the response provides the current sequence/hash. Stop and drain the old device before rotation. Revocation endpoint accepts signed canonical CBOR {"subject": ..., "generation": ...}. Certificate history supports verification of past events. CA private keys stay offline.

Encrypted payload and unsigned event columns are stored as AES-256-GCM envelopes bound to event hash and field name; SQLite WAL and backups of encrypted records contain ciphertext, not decrypted telemetry fields. Metadata, certificate tables, indexes, validator state, logs and other auxiliary files are not full-volume encrypted. Use encrypted volumes for complete live-volume coverage and the encrypted backup tool below, protect keys separately, and do not reuse plaintext databases. The outbox uses a separate AEAD key and path binding; move it only through a controlled migration. Existing plaintext data is not automatically migrated.

## Encrypted backups

Set QEDGECHAIN_BACKUP_KEY_FILE to a separate protected 32-byte random key. Run python -m edgechaindb.secure_backup create ledger.db backup.qeb and python -m edgechaindb.secure_backup restore backup.qeb restored.db. The tool uses a consistent SQLite snapshot, AES-256-GCM over the full serialized database, a fresh nonce and authenticated format marker. It creates no plaintext temporary backup, never overwrites an existing destination, and limits snapshots to 128 MiB. Verify the restored ledger, externally retained witness anchor, lifecycle records and pinned membership before use. The backup does not include signing keys, validator anti-equivocation databases, outboxes or witness state; protect those separately and never roll validator state back. Larger databases require volume-level encrypted backup tooling.

## Independent voting and witness
Transfer a consistent snapshot (SQLite backup API, not raw copy during writes) to independently administered validators via an authenticated channel. Each validates the ledger and pinned membership, stores its vote durably and emits a signature: python -m edgechaindb.validator_node --snapshot candidate.db --key validator.key --authority v2 --height 1 --state votes.db. Submit the emitted JSON to /blocks/1/signatures using that validator's scoped token. Keep each validator's state and keys independent; restore protection is essential. This is fixed-membership single-round Byzantine safety, not a complete network consensus protocol: view change, replicated state machine, automatic failover and liveness remain unimplemented. Never reset validator vote state. Candidate snapshots must be isolated from concurrent writes.

On an independently administered witness host run python -m edgechaindb.witness --snapshot candidate.db --witness-key witness.key --anchor latest.cbor. Serialize witness invocations and protect its latest anchor against rollback. Distribute that anchor through a trusted channel. The verifier checks the externally supplied height/hash against a finalized block. A witness cannot detect rollback beyond its most recent retained anchor. Certificate lifecycle state is not itself committed by the block hash; independent lifecycle audit anchoring remains necessary.

## Transport
Use deploy/nginx-pq.conf with nginx linked to OpenSSL 3.5+ and locally provisioned TLS certificates. Validate nginx -t and verify negotiated X25519MLKEM768 using openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768 -verify_return_error -verify_hostname HOST. The template enforces hybrid key exchange, TLS 1.3 and AES-256-GCM; it does not guarantee post-quantum TLS certificate authentication. Actual TLS negotiation, client compatibility and certificate infrastructure must be tested. The gateway binds loopback outside lab mode. The device client requires HTTPS and scoped tokens; client trust store must be configured by the operator.

## Hardware signer
The UNIX socket adapter sends a JSON line with algorithm, context hex and message hex; the provider returns {"signature":"hex"} plus newline. Signatures are verified against the pinned public key. Configure socket owner permissions and a real HSM/KMS service supporting ML-DSA-65 with the QEdgeChainDB/v2 context. The adapter never exports a private key, but it does not establish hardware attestation or guarantee the provider uses hardware. Real hardware integration and tests remain external.

## Batching and evaluation
The /events/batch API accepts up to 32 individually signed events, with explicit partial acknowledgment; device recovery adapts transport batch size to backlog and byte budget. Aggregate single-signature batches remain an experimental primitive; they are not accepted as ordinary ledger events.
Run python -m edgechaindb.benchmarks.adversarial_security --trials 100 for tamper rejection and measured latency. Run the entire pytest suite for regression evidence. This does not establish adversarial robustness against all threats.

## Audit
No independent audit has been performed. Review trust boundaries, key provisioning and entropy, nonce limits, database rollback, certificate replay and lifecycle integrity, quorum intersection and durable vote state, malformed CBOR, resource limits, batch continuity and external witness availability. Require independent reviewers, reproducible test evidence, a remediation register and retesting before production use.
