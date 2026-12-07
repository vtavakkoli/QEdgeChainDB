# Changelog

## Unreleased — network diagnostics and licensing

- Capture the real network setup stderr, preflight each nonzero loss probability before starting a campaign, and add an explicit verified IPv4 iptables random-drop backend for hosts without netem. No fallback or relaxation of the ledger acceptance criteria.

- Distribute QEdgeChainDB under Apache License 2.0, retaining the original EdgeChainDB MIT notice and attribution. Package metadata records both applicable licenses. Previously archived releases are unchanged.

## 0.2.0 — research reliability release

- Bound transient retries using per-device jitter; fail fast on permanent HTTP responses and retain enrollment across reconnects.
- Distinguish durable acceptance from asynchronous lab quorum finalization; resume a persisted partial proposal, verify it before completing the quorum, and report end-to-end finalization separately.
- Require explicit verified Linux netem or explicitly selected application fault injection; configure netem in a restricted root setup and drop to the unprivileged worker before generating telemetry.
- Preserve timeout diagnostics, worker failure metrics and separate retry counts.
- Add targeted reproduction of the observed 50-device, 10,000-event failure, network loss verification profile and release package workflow.
- Retain the prior 179/180 Docker result including its failure; no claim that the full v0.2.0 campaign has already passed.

## 0.1.0 research evaluation

- Matched upstream baseline, PQ primitive comparison and encrypted ledger factorial ablation.
- Virtual deadline-aware batching, BFT reference fault schedules, lifecycle/rollback/backup attack evaluation.
- Raw research artifacts and protocol with claim boundaries; full target-hardware results and independent audit remain outstanding.


## 0.1.0 (experimental)

- Post-quantum protocol v2: ML-DSA-65, SHA-384, protected key files and authenticated API boundary.
- Fresh keys and storage required. No legacy fallback.
- Integration validation pending; see README and security policy.

## Upstream history (EdgeChainDB)

# Changelog

All notable changes to EdgeChainDB are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning for published releases.

## [Unreleased]

### Fixed

- Included the repository Dockerfile in the runtime/test image so the containerized pytest suite can execute repository-structure tests from `/app` without `FileNotFoundError`.
- Changed experiment-worker timeout handling from a fixed post-generation drain deadline to a no-delivery-progress timeout. High-contention workers can now continue draining while events are actively delivered instead of being reported as failed solely because total drain time exceeded the configured window.
- Added a regression test covering the timeout boundary and invalid timeout configuration.

### Added

- Generic validation runner with adversarial tamper injection, matched unsigned SQLite baseline measurements, and offline durability/checkpoint-loss boundary experiments. The historical reviewer-validation command remains as a compatibility alias.
- Optional fail-closed durable outbox capacity enforcement with explicit overflow errors and regression coverage.
- CI smoke execution for the generic validation profile on the Python 3.12 reference runtime.
- Docker Compose `validation` profile for reproducible smoke and full validation runs.
- MIT license.
- GitHub Actions validation across Python 3.11, 3.12, and 3.13.
- Docker Compose configuration validation.
- Dependabot configuration for Python and GitHub Actions dependencies.
- Security policy, contribution guide, pull-request template, and citation metadata.

## [0.8.3] - 2026-07-21

### Added

- Dynamic Docker experiment matrix with balanced screening, outage injection, packet-loss simulation, resumable execution, and HTML/JSON/CSV reporting.
- Scalable SQLite-backed experiment outboxes and resource sampling.
- Tamper-evident device micro-chains, Merkle-rooted blocks, authority quorum finality, selective proofs, and SQLite WAL persistence.
