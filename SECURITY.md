# Security policy

> Historical v0.1 profile. See [advanced security guide](docs/ADVANCED_SECURITY.md) for newer integration details and limitations.

QEdgeChainDB is an experimental research prototype; no production security guarantee or independent audit is claimed. Report vulnerabilities through GitHub private vulnerability reporting if enabled or contact the maintainer privately. Do not post exploit details or secrets publicly.

The v2 profile rejects legacy Ed25519 keys and signatures. Use fresh storage. Encrypted key files and distinct read/admin token files are required outside explicit lab mode. Deploy only behind an authenticated encrypted transport; the current server itself does not negotiate PQ TLS. Do not mount the Docker socket or use lab mode in any real deployment.

See [security profile and limitations](docs/QEDGECHAIN_SECURITY.md).
