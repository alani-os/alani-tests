# alani-tests

Cross-repository integration, ABI conformance, syscall compatibility, security regression, and fixture tests.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | QA team |
| Aliases | `alani-conformance` |
| Architectural dependencies | `alani-abi`, `alani-protocol`, `alani-ipc`, `alani-filesystem`, `alani-sim`, `alani-corpus`, `alani-policy` |

## Quick start

```bash
cargo fmt -- --check
cargo test --all-features
```

## Public skeleton

The crate is dependency-free and `no_std` compatible. It currently exposes draft MVK contracts for:

- Cross-repository conformance matrices for ABI, protocol, IPC, filesystem, simulation, corpus, and policy contracts.
- Deterministic fixture records with schema, digest, data-class, redaction, and trace metadata.
- Host-mode harness plans, evidence records, execution summaries, and release-gate policies.
- Regression suites that fail closed when high-severity open regressions remain.
- QA rights, audit/evidence requirements, trace context validation, and stable error labels.

Keep public API changes synchronized with `docs/repositories/alani-tests.md`, Doc 42, Doc 43, Doc 45, and Doc 46.
