# CipherLint: reference workflow (C01)

Status: C01 reference acceptance specification, not a completed scan. C03–C13 implement local runtime, metadata validation, report storage, source discovery, syntax frontends, CryptoIR, bounded flow and declarative rules. C14 adds a dedicated weak RNG check; C30 subsequently accepted the bounded local reference workflow; see [actual evidence](../evidence/C30.json) and [user guide](../release/USER_GUIDE.md). The machine contract is [clone-to-value.json](../../tests/scenarios/clone-to-value.json).

## Scope and fixtures

Rust CLI, bounded PHP/Python syntax and offline rules. Source remains local; viewer imports reports only. The corpus at [C01](../../tests/fixtures/cipherlint/C01/README.md) is repository-owned Apache-2.0 synthetic data. No source execution, real secrets, accounts or third-party corpus. Weak RNG in key generation is the bounded reference rule; safe alternatives do not imply general security. Rule IDs and typed wire fields are finalized by C04/C13/C14 and the stable ID algorithm by C18.

| Fixture | Expected result |
|---|---|
| PY-UNSAFE-RNG | Complete; one explained weak-randomness finding at key_bytes; recommend secrets.token_bytes |
| PY-SAFE-RNG | Complete; zero findings for this rule |
| PHP-UNSAFE-RNG | Complete; one explained weak-randomness finding at key_bytes; recommend random_bytes |
| PHP-SAFE-RNG | Complete; zero findings for this rule |
| PY-INVALID-SYNTAX | Partial; syntax diagnostic and incomplete coverage; never clean |

## C30 acceptance contract (actual proof recorded separately)

1. **install** — Install local CLI from a clean source clone. Expected: Version and help succeed; no external account or sibling clone. Failure: Missing required tool reports explicit installation error.
2. **scan** — Scan safe, unsafe and malformed inputs separately without executing them. Expected: Match each fixture expectation; incomplete coverage is explicit. Failure: Malformed input reports partial scan with syntax diagnostic; never silently clean.
3. **repeat** — Repeat with identical source and rule pack. Expected: Finding IDs and ordering are identical; scan IDs may differ. Failure: Any finding identity drift fails acceptance.
4. **sarif** — Export JSON and SARIF 2.1.0. Expected: Valid reports contain relative locations, explanation and remediation; stable IDs correlate. Failure: Malformed or unsupported report is rejected.
5. **viewer** — Open the report in the local viewer. Expected: Findings and partial coverage are visible without transmitting source. Failure: Invalid report fails closed without rendering unsafe markup.
6. **privacy** — Observe process and network boundaries during scan and import. Expected: No source execution; no source or report transmission to external endpoints. Failure: Unexpected execution or external transmission fails acceptance.
7. **restart** — Restart local process and reopen saved report. Expected: Previously saved report remains readable; finding IDs unchanged. Failure: Missing or corrupt report is explicit; never fabricate recovery.
8. **restore** — Restore an exported report and baseline from known-good local copies. Expected: Verified bytes are restored and same findings and coverage are available. Failure: Corrupt or incompatible copy is rejected without overwriting valid state.

Required invariants: no source execution; deterministic finding IDs; unsupported syntax and incomplete scan are explicit. Domain results carry scan_id, source_digest, rule_pack_digest, engine_version, findings and coverage. Findings carry stable identity, relative location and explanation/remediation; SARIF 2.1.0 is the supported detailed interchange format. No absolute source paths or raw source snippets are required in exported reports. Scan limits remain those of product/project.json. Restart/restore were not demonstrated in C01; C30 implements the actual clean-clone acceptance test. Do not infer success from the scenario specification.

## Verify specification

Run `npm run validate:plan`, `node scripts/verify-reference.mjs` and `node --test tests/web/reference-contract.test.mjs`. The validator reads fixture bytes only, checks domain invariants, expected outputs, path confinement and license/provenance, and emits SHA-256 identities. It does not execute fixture code or produce findings. A clean source clone must reproduce the complete workflow at C30.
