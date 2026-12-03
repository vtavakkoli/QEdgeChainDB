# Independent review and release gate

Status: not audited. This checklist is for an independent reviewer, not a claim of certification.

| Review area | Required evidence | Status |
|---|---|---|
| Cryptographic profile | FIPS 204 vectors, algorithm/context binding, downgrade tests | Pending independent review |
| Storage | Wrong-key tests, WAL and backup inspection, nonce budget, restore exercises | Pending independent review |
| PKI lifecycle | Enrollment authorization, rotation/revocation races, historical verification and lifecycle rollback | Pending independent review |
| Validator quorum | Distinct administration, malicious proposals, equivocation and state rollback, partition/liveness analysis | Pending independent review |
| Witness | Stale anchor, fork, missing anchor, concurrent witness and disaster recovery | Pending independent review |
| Transport | Actual hybrid TLS handshake, certificate verification, negative classical-only handshake | Pending deployment testing |
| Hardware | Genuine ML-DSA provider, non-exportability, access controls, attestation | Pending hardware testing |
| API | Scope confusion, replay, resource exhaustion, fuzzing, proxy bypass | Pending independent review |
| Supply chain | Dependency/SBOM inventory, reproducible build, signed release, vulnerability scan | Pending independent review |

Record findings with severity, affected commit, reproduction, remediation and independent retest. Block production release on unresolved critical or high findings. Separate reviewer identity from implementation author. Do not equate passing CI with an audit.

## Additional assurance requirements

Review the single-slot BFT view-change engine against a formal protocol model; test asynchronous partitions, crash/restart, Byzantine leaders, delayed messages, state rollback and state transfer before integrating finality. Verify single-device signed batches and PKI journal replay/anchor rollback against independently collected evidence. Record actual deployment configuration, hardware attestation chain, and independent reviewer sign-off. See SECURITY_ASSURANCE.md. No review has been completed.
