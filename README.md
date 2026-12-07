# QEdgeChainDB
### Post-Quantum Secure Edge Blockchain Database

[![DOI](https://zenodo.org/badge/github/1481962324.svg)](https://doi.org/10.5281/zenodo.24928298)
[![Release](https://img.shields.io/github/v/release/vtavakkoli/QEdgeChainDB)](https://github.com/vtavakkoli/QEdgeChainDB/releases/latest)
[![CI](https://github.com/vtavakkoli/QEdgeChainDB/actions/workflows/ci.yml/badge.svg)](https://github.com/vtavakkoli/QEdgeChainDB/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![ML-DSA-65](https://img.shields.io/badge/Signature-ML--DSA--65-006D77)](https://csrc.nist.gov/pubs/fips/204/final)
[![SHA-384](https://img.shields.io/badge/Hash-SHA--384-006D77)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
[![Docker](https://img.shields.io/badge/Docker-lab-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![Protocol](https://img.shields.io/badge/Protocol-v2-5746AF)](docs/QEDGECHAIN_SECURITY.md)
[![Status](https://img.shields.io/badge/Status-experimental-orange)](SECURITY.md)

**QEdgeChainDB** is an edge-first, tamper-evident IoT telemetry ledger designed to resist future quantum attacks on digital signatures. It extends [EdgeChainDB](https://github.com/vtavakkoli/EdgeChainDB) with NIST-standardized ML-DSA-65 signatures, SHA-384 commitments, a versioned protocol, protected key files and an authenticated API boundary.

> Research release v0.2.0. Integration tests and security review are required. Post-quantum signatures do not make an entire system quantum-secure. The Docker Compose stack is for an isolated, trusted research lab only.

## Paper-grade system experiments

The [paper evaluation guide](docs/PAPER_EVALUATION.md) adds a strict reproduction of the original CloudCom 180-run design, a real multi-container pilot, an actual concurrent HTTP crash/restart and signed-batch study, source-oracle completeness checks and separate evidence paths. On Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile pilot -Campaign pilot01
```

Use the paper profile for the full campaign after the pilot; no historical EdgeChainDB result is represented as a QEdgeChainDB measurement.

## Reproducible research evaluation

[Research protocol](docs/RESEARCH_PROTOCOL.md) · [Research validation workflow](https://github.com/vtavakkoli/QEdgeChainDB/actions/workflows/research.yml)

The research suite compares Ed25519 and ML-DSA parameter sets, runs the pinned upstream ledger baseline, isolates encryption/batching costs, measures virtual deadline-aware batching, and evaluates reference BFT and recovery fault scenarios. Smoke CI artifacts are preliminary; full evaluation requires executing the full profile on target hardware.

## Security assurance extensions (experimental)

See [security assurance guide](docs/SECURITY_ASSURANCE.md) for the PBFT-style reference view-change engine, single-signature record batching, independently anchored PKI lifecycle journal, encrypted-volume deployment gate, and hardware/TLS validation tools. These do not establish production readiness or an independent audit.

## Advanced security integration (experimental)

The [advanced security guide](docs/ADVANCED_SECURITY.md) documents configuration, scope and limitations of encrypted telemetry and outboxes, pinned-root device certificates, rotation/revocation, independent validator voting, scoped credentials, hybrid TLS proxy and witness tooling. The original Docker lab remains intentionally separate. The independent audit is not complete.

## Architecture

```mermaid
flowchart TD
    D[IoT devices: ML-DSA-65] --> O[Offline event queue]
    O --> G[Gateway: authenticated API]
    G --> V[Signature and sequence validation]
    V --> L[SQLite ledger]
    L --> M[SHA-384 Merkle tree]
    M --> Q[ML-DSA-65 quorum certificates]
    Q --> P[Integrity verification and proofs]
    P --> B[Benchmark and audit reports]
    G -. planned hybrid PQ TLS .-> T[Secure transport]
    Q -. planned .-> I[Independent validators and external witnesses]
```

## Security profile

| Function | Implementation / status |
|---|---|
| Device and authority signatures | ML-DSA-65, FIPS 204; 1,952-byte public keys, 3,309-byte signatures |
| Event, block, policy and Merkle commitments | SHA-384, 48-byte digests |
| Key identifiers | Full SHA-384 with domain separation |
| Wire protocol | v2, deterministic CBOR, reject legacy keys and ledger formats |
| Private-key files | Password-protected PKCS#8 in authenticated mode; owner-only permissions |
| API boundary | Distinct administrator and read-only bearer tokens, bounded request body |
| Replay protection | Sequential event chains and signed previous hash |
| Quorum | Distinct authority keys; co-located signers remain a research limitation |
| Transport, storage and independent consensus | Hybrid TLS proxy template, encrypted fields, independent fixed-membership voting; full BFT liveness and volume encryption pending |

The default non-lab API requires secret files. Scoped device and validator tokens are supported; bearer credentials must never be transmitted over unencrypted networks. See [security details](docs/QEDGECHAIN_SECURITY.md).

## Quick start (local research)

Requirements: Python 3.11+, a cryptography 50.x backend with ML-DSA support, and fresh keys/database. Do not reuse EdgeChainDB data or secrets.

```bash
git clone https://github.com/vtavakkoli/QEdgeChainDB.git
cd QEdgeChainDB
python -m pip install -e ".[dev]"
python -m pytest
```

Run the isolated demo (no public network exposure):

```bash
QEDGECHAIN_LAB_MODE=1 edgechain-demo --help
QEDGECHAIN_LAB_MODE=1 python -m edgechaindb.validation --profile smoke --result-dir result/validation
```

PowerShell:

```powershell
$env:QEDGECHAIN_LAB_MODE = "1"
python -m edgechaindb.validation --profile smoke --result-dir result/validation
Remove-Item Env:QEDGECHAIN_LAB_MODE
```

The Python module and CLI names remain compatible with upstream (edgechaindb and edgechain-*). The distribution package is qedgechaindb.

### Docker research lab

```bash
docker compose config --quiet
docker compose build test
docker compose run --rm --no-deps test python -m pytest
docker compose up -d --build
```

The monitor and API bind to localhost in the Compose configuration. The stack explicitly enables insecure lab mode and includes Docker socket access for experiment orchestration. Use only a trusted, isolated test host; it is not a production deployment template. Stop the lab with `docker compose down`.

## Research and reproducibility

Use the original EdgeChainDB implementation as the classical Ed25519/SHA-256 baseline, and QEdgeChainDB as the PQ profile. Measure actual signature and key sizes, signing/verification latency, throughput, finalization latency, storage and bandwidth costs, energy, offline recovery, and adversarial tamper detection.

```bash
docker compose --profile validation run --rm validation
docker compose --profile experiment run --rm experiment
```

Existing benchmark harnesses and experiment matrices were ported from upstream. No original benchmark results are represented as new PQ measurements.

## Security roadmap

1. Hybrid ML-KEM-768 TLS and mutual authentication.
2. Independent validators, authenticated membership and BFT finality.
3. Per-device enrollment and authorization, key rotation/revocation and hardware-backed keys.
4. Database and backup encryption, external checkpoint witnesses and rollback detection.
5. Supply-chain controls, independent audit, fuzzing and security evaluation.

## Keywords

Post-quantum cryptography · Quantum-resistant blockchain · Edge computing · IoT security · Distributed ledger · ML-DSA · ML-KEM · Merkle trees · Tamper-evident storage · Zero trust · Cryptographic agility · Byzantine fault tolerance · Secure telemetry · Quantum security · Offline-first systems

## Software citation and archival DOI

QEdgeChainDB v0.2.0 is available as a versioned research software release.

- **Software DOI:** [10.5281/zenodo.24928299](https://doi.org/10.5281/zenodo.24928299)
- **Zenodo repository archive (DOI badge target):** [10.5281/zenodo.24928298](https://doi.org/10.5281/zenodo.24928298)
- **Release:** [QEdgeChainDB v0.2.0](https://github.com/vtavakkoli/QEdgeChainDB/releases/tag/v0.2.0)

When citing the software, include the version and software DOI. Cite the original EdgeChainDB CloudCom paper separately for the classical baseline; see [PAPER.md](PAPER.md).

## Provenance and license

Derived from [EdgeChainDB](https://github.com/vtavakkoli/EdgeChainDB) at upstream commit [37d5f64](https://github.com/vtavakkoli/EdgeChainDB/commit/37d5f64a3933cd8b3747923cb6f88f6aecb50b8f). QEdgeChainDB is distributed under the [Apache License 2.0](LICENSE). Incorporated EdgeChainDB material retains its original [MIT copyright and permission notice](LICENSES/MIT.txt); see [NOTICE](NOTICE) for attribution and modification history. Previously published releases remain subject to the licenses shipped with those releases. The upstream paper and citation files document the baseline, not a published QEdgeChainDB evaluation. See [PAPER.md](PAPER.md), [CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md).

## v0.2.0 targeted validation

The release separates laboratory ingestion from quorum finalization, preserves interrupted proposals, bounds retry amplification and requires verified netem rather than silently falling back. See [the v0.2.0 validation protocol](docs/V020_VALIDATION.md). Historical v0.1.0 results are not v0.2.0 measurements.
