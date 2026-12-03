# QEdgeChainDB
### Post-Quantum Secure Edge Blockchain Database

[![Research prototype](https://img.shields.io/badge/status-research%20prototype-orange)](https://github.com/vtavakkoli/QEdgeChainDB)
[![Target signature](https://img.shields.io/badge/target-ML--DSA--65-blue)](https://csrc.nist.gov/pubs/fips/204/final)
[![Target hash](https://img.shields.io/badge/target-SHA--384-blue)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

QEdgeChainDB is the post-quantum security successor to [EdgeChainDB](https://github.com/vtavakkoli/EdgeChainDB), an edge-first tamper-evident IoT telemetry ledger. The project targets quantum-resistant device authentication, quorum-certified blocks, deterministic CBOR, secure offline recovery, and a hardened API.

**Status:** initialization; implementation and integration validation are pending. Not a production security product.

## Security roadmap
- ML-DSA-65 signatures and SHA-384 event/block/Merkle hashing.
- Versioned wire protocol, legacy rejection, protected private keys.
- Authenticated API, bounded requests, independently operated validators.
- Hybrid post-quantum TLS, storage encryption, key lifecycle and external checkpoints.
- Reproducible benchmarks against the original EdgeChainDB.

## Keywords
Post-quantum cryptography, quantum-resistant blockchain, IoT security, edge computing, distributed ledger, ML-DSA, ML-KEM, Merkle trees, zero trust, cryptographic agility, Byzantine fault tolerance, tamper-evident storage.

## Upstream
Original implementation and research baseline: [EdgeChainDB](https://github.com/vtavakkoli/EdgeChainDB). The original repository is unchanged.
