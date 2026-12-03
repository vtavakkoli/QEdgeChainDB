# QEdgeChainDB evaluation protocol

## Research questions and claim boundaries

RQ1: What is the measured overhead of NIST ML-DSA compared with classical Ed25519 at matched payload sizes? RQ2: How much of the PQ overhead is amortized by same-device signed record envelopes, and what is the queue residence-time tradeoff? RQ3: What overhead is attributable to AES-GCM field encryption? RQ4: Which selected lifecycle, rollback and tamper cases are rejected, and under what trust assumptions? RQ5: Does the single-slot BFT reference engine recover in the specified deterministic failure scenarios, and where does progress stop?

The contribution candidate is the combination of signed, deadline-aware telemetry batching, independently anchored identity lifecycle, and a tamper-evident PQ ledger for edge/IoT. The deadline policy is currently a virtual-clock reference policy, not an integrated device scheduler. The BFT reference engine is not the live ledger consensus path. These hypotheses must be evaluated, not stated as proven findings.

## Frozen comparison plan

| Study | Conditions | Main outcomes |
|---|---|---|
| Primitive microbenchmark | Ed25519, ML-DSA-44/65/87; 64 and 256-byte messages; 10 independent runs, 250 measured operations per run | key/signature bytes, keygen, p50/p95 signing and verification |
| Matched full-ledger baseline | Original EdgeChainDB at 37d5f64a3933cd8b3747923cb6f88f6aecb50b8f vs this exact revision, same runtime, same records, one authority, 32 envelopes/block | records/s, wire bytes, allocated SQLite bytes, verification time |
| Factorial ledger ablation | 1/4/16/64/128 records per envelope where canonical size budget permits; AES-GCM on/off, matched record counts and payload sizes | records/s, bytes/record, DB size, envelope count, p95 ingestion, full verification |
| Virtual-clock queue study | steady/sparse/bursty arrivals; fixed 1/8/32/128 and EWMA adaptive 128; common 100 ms queue deadline, 10 seeded runs | queue delay, envelope count, signature bytes, deadline violations, conservation |
| BFT fault study | 4 and 7 validators; normal, silent leader, restart, prepared recovery, insufficient online quorum, duplicate/tampered votes; 10 scheduled repetitions; exhaustive size-q quorum intersection for n=4/7/10 | decisions, recovery views, rejection, measured local elapsed time |
| Security recovery | valid controls, replay, rotation, revocation, PKI/ledger rollback against latest trusted anchor, ciphertext and backup corruption | expected vs actual acceptance and latency |

Smoke profile exercises fewer conditions and repetitions. Full profile is the primary exploratory experiment, not evidence that the hypotheses hold until executed. Run on a dedicated host with stable CPU settings, record CPU model, RAM, OS, Python, SQLite, cryptography/OpenSSL versions, commit identifiers and network configuration. Randomize condition order; workload seeds are paired, cryptographic entropy is not fixed. Use independent-run medians and run-level bootstrap 95% intervals (only >=5 runs); report uncertainty, raw results, failures, negative outcomes and all tested conditions. Avoid selecting only favorable seeds. For matched comparisons, calculate paired ratios by seed/rep; use independent hosts or repetitions for confirmatory inference. The CI runner is shared and not representative of constrained IoT hardware.

## Run
The GitHub Actions Research validation workflow executes the smoke profile on PRs and main and exposes a manual full profile. Artifacts retain CSV raw rows, summary, source/environment manifests and checksums. The existing Docker validation and experiment matrix remain available. On a clean isolated checkout with dependencies installed:

```bash
git clone https://github.com/vtavakkoli/EdgeChainDB.git ../EdgeChainDB-baseline
git -C ../EdgeChainDB-baseline checkout 37d5f64a3933cd8b3747923cb6f88f6aecb50b8f
python -m edgechaindb.benchmarks.pq_research --profile full --out result/pq-study
python scripts/matched_ledger_baseline.py --upstream ../EdgeChainDB-baseline --repetitions 10 --records 256 --out result/matched
python -m edgechaindb.benchmarks.bft_faults --repetitions 10 --out result/bft.json
python -m edgechaindb.benchmarks.batching_policy --repetitions 10 --records 2000 --out result/batching.json
python -m edgechaindb.benchmarks.security_recovery --repetitions 10 --out result/recovery.json
python scripts/research_report.py --root result
```

All commands require new output paths. Preserve existing results before rerunning. The matched script verifies clean tracked revisions and executes each source in a separate process with common installed dependencies; no new dependencies are installed. One-authority comparisons isolate overhead, not decentralization; encryption and batching ablations compare within QEdgeChainDB. Logical record count is held constant but envelope/block count changes with batching. The virtual-clock study does not measure network, signing or finalization delay.

## Threat assumptions and validity

Trust the pinned root and latest independently retained checkpoint/PKI anchor; no detection of rollback after that anchor until witnessed. Compromised device keys can sign malicious data; no claim of semantic truth. ML-DSA is standardized, not mathematically proven quantum secure; AES-XTS volume encryption needs deployment and does not provide integrity. A signed batch authenticates the whole ordered envelope, not independent signatures or a per-record inclusion proof. At most f Byzantine validators under fixed membership and honest durable state are assumptions; quorum intersection alone is not a formal safety/liveness proof. The reference BFT schedule study uses local calls and durable databases, not networked replicated application. Partition cases intentionally demonstrate lack of progress without quorum. Existing lab Docker profile is not production deployment.

## Before journal submission

Run the full matrix on a stable host and at least one constrained ARM/edge device; measure real energy with calibrated hardware or clearly distinguish estimates. Add real networked BFT transport, timing/state-transfer and adversarial network experiments if claiming distributed liveness; formalize safety and conditional progress and get independent review. Benchmark multi-device scale, offline recovery and throughput with the existing Docker matrices. Compare with relevant independently implemented systems if making superiority claims. Test actual encrypted volumes, actual hardware ML-DSA attestation and real deployed TLS if making those deployment claims. Preserve audit findings and reproducibility bundle; no independent audit or field deployment is asserted by this protocol.
