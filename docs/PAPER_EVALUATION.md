# Paper-grade system evaluation

> v0.2.0 changes the lab finalizer and retry path. See [targeted validation](V020_VALIDATION.md) for precise rerun requirements. The paper and extended profiles now select application injection explicitly. Linux netem is strict and separate.

The original EdgeChainDB CloudCom 2026 paper reports 180 canonical runs, 499,950 events delivered/finalized and successful ledger/SQLite checks (see PAPER.md). These are **upstream** findings, not measurements of QEdgeChainDB. The original matrix is preserved, including workload design and seed. The new paper campaign explicitly distinguishes signed envelopes (ledger events) from logical records in a batch.

## Windows / Docker Desktop

Use an isolated, trusted Docker host with sufficient disk and CPU. The dynamic runner has Docker socket access. Do not run multiple campaigns concurrently. Stop unrelated workloads for stable measurements. Local tracked changes no longer block execution. The host manifest marks a modified checkout, and the built image ID is retained. For publication, prefer a clean checkout or independently preserve the exact modified source. From your checkout:

```powershell
git pull origin main
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile pilot -Campaign pilot01
```

Pilot runs four actual Docker matrix cases (3 devices, 90 total events each, 3-of-4 co-located authority threshold, 0/5% application loss and 0/3-second startup outage), eight concurrent loopback HTTP conditions, and PQ/recovery/reference BFT/batching smoke studies.

Inspect reports and failures before the full campaign. The exact upstream matched screening design is:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile paper -Campaign paper01 -PlanOnly
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile paper -Campaign paper01
```

The paper profile has 60 configurations x 3 repetitions = 180 Docker runs and 499,950 nominal events; extended selects five repetitions (300 runs). Runtime depends on hardware and outage duration; no 24-hour guarantee. Both run the separate full HTTP study (180 conditions: five repetitions, 1/5/20 devices, single/8/32-record batches, encryption on/off, crash/control; 120 records per device). Results live under result/paper/<campaign> and result/experiments/paper/<campaign>. The Docker matrix journals attempts, resumes using the same campaign name, and does not silently rerun failed cases (use -RerunFailed after inspecting the failure). A different image/revision needs a new campaign. HTTP and research studies require new result paths; inspect partial/failed output and choose a new campaign or explicitly skip a completed stage. Do not interpret existing files as proof of successful completion. The wrapper aborts on a failing stage. Use -SkipMatrix for only the HTTP/research suite, or -SkipHttpStudy -SkipResearchStudies for only the Docker matrix. -MaxRuns limits the selected matrix subset, not the number of successes.

For the matched **classical** system, run the original repository separately at the pinned baseline (RESEARCH_PROTOCOL.md), with the same Docker resources, YAML design and packet-loss mode. The upstream executable does not have the new source-oracle gate; compare overlapping metrics only, and state that difference. Run matched primitive/ledger baseline from the research workflow. Do not merge old classical results into new PQ result directories.

## Acceptance criteria

Every Docker matrix run requires every generated source event delivered and finalized, no outstanding outboxes/proposals, exact per-device source chain tips, matching full ledger count, SQLite quick_check, quorum on each finalized block and sampled source-generated Merkle proofs (first/middle/last). A failed check is a failed run, with evidence retained. Worker HTTP acknowledgments must match source event hash. Source proof verification is against the returned finalized block and full ledger verification, not against an independently trusted remote checkpoint. Generated serialized bytes and attempted HTTP JSON-body bytes including retries are distinct metrics; neither is total on-wire bytes including TLS/TCP headers. Historical v0.1.0 application loss fallback is not measured network-layer loss; v0.2.0 uses explicit application mode or strict netem. Gateway outage in the Docker matrix starts before workers, not during active ingestion.

The loopback HTTP study uses an actual separate gateway process and concurrent client threads. The crash condition kills it after accepted events exist, keeps the last acknowledged item unremoved to emulate lost local acknowledgement, signs and durably queues additional records offline, restarts on the same database, and checks exact record content/order by independently reading the committed database. The test verifies count, finality, source tips, proof samples, duplicate retries, SQLite integrity and encrypted field envelopes. Encryption keys in this lab are temporary local files, not a production vault. This is a process kill, not a physical power-loss or independent validator test. HTTP runs use lab mode and co-located authority keys, not independent BFT or production TLS.

## Research outputs

The Docker matrix retains per-run config, acceptance.json, result.json, journal.jsonl, results.csv, summary.json, HTML reports and failure logs. The HTTP study retains per-run logs, CSV results, JSON summary and checksum. Compare throughput, storage, signature/JSON bytes, p50/p95/p99 latency, recovery time, completeness and resource sampling. Energy estimates are explicitly estimates; physical device energy requires external measurement. Report all attempts and failed runs, not only the canonical successes; stratify actual loss mode and batch/encryption conditions. For inference, use independent repetitions, paired seeds and report uncertainty; do not treat individual records within a run as independent runs.

## Remaining research limits

Neither passing pytest nor this campaign proves general security. The live gateway still uses fixed-threshold finality, not the view-change reference engine. Actual independent BFT deployment, physical encrypted volumes, HSM, external audit, hardware/network energy and production TLS validation remain separate research gates. The tests do not establish endurance for untested workloads. Full target-hardware results must be generated and reported.
