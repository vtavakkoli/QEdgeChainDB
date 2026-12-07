# v0.2.0 reliability and targeted validation

## Historical evidence

The v0.1.0 paper campaign recorded 179 of 180 Docker runs passing. The one failed case used 50 devices, 10,000 events, block size 1, quorum 3-of-4, application-level loss 1%, outage 300 s, and repetition 3. Twelve workers were still active at the 3,600 s deadline. Its failure remains part of the original evidence. The 180 HTTP scenarios passed; all 134 successful nonzero-loss Docker runs used application fallback, not verified netem. Do not mix v0.1.0 and v0.2.0 result directories or retroactively attribute the old metrics to the new release.

## Changes and exact regression

The lab worker retains durable enrollment, uses independent capped exponential retry jitter, separates permanent errors from temporary HTTP and transport failures, and uses a 30 s request timeout instead of 5 s. The dynamic lab gateway separates durable acknowledgment from threshold finalization; its one finalizer resumes an interrupted proposal with the same hash and verified ledger. The original 3,600 s post-restart budget is unchanged and now includes completion of finalization. Receipt latency is not finality latency: use delivery_and_finalization_seconds and finalized_events_per_second for the new mode. Default non-lab API semantics are unchanged. These changes address plausible failure mechanisms; a root cause is not proven until the exact regression is rerun.

```powershell
git pull origin main
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile targeted -Campaign v020-timeout
```

Three full repeats of the failing condition, preserving the original timeout, workload, application loss and outage. All must pass the strict acceptance oracle before claiming resolution on the original host. The short CI single-event quorum regression is not equivalent to this target-host test.

## Verified network loss

Application mode intentionally drops attempted submissions before HTTP. Linux netem mode now fails if installation or readback fails. The worker starts with only NET_ADMIN, SETUID, SETGID, installs and reads back the qdisc, then drops to UID/GID 1000 before any key or telemetry operation. No host network namespace or privileged container is used. Linux kernel support is required. The Windows-compatible paper/extended profiles explicitly select application injection; no silent substitution is allowed.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_paper_validation.ps1 -Profile netem -Campaign v020-network
```

48 runs, 3 repetitions per factor combination; require actual netem readback in every nonzero-loss worker. If Docker Desktop's kernel lacks netem support, execute on a compatible Linux host; do not rename application results as network packet loss. Readback verifies configured qdisc, not exact realized packet-loss rate.

## Publication protocol

Keep v0.1.0 results as historical evidence. Same-device EdgeChainDB data can be used as a historical comparator if hardware, workloads, runtime and configurations are documented as comparable. A same-device run alone does not establish a matched contemporary benchmark. No full v0.1.0 rerun is necessary to describe those historical findings. To make v0.2.0 performance claims, run affected workloads again, including relevant HTTP or Docker comparisons; the new async matrix changes the meaning of receipt latency. Preserve exact version and results, report every attempt including failures, medians and run-level intervals. Existing BFT reference, virtual batching, cryptography and security results do not prove the live gateway is distributed BFT or production-audited.

The release publishes an installable wheel and source distribution; a DOI is separate from GitHub release publication. The release includes code but not the private experimental archive.
