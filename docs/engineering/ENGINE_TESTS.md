# C06 — actual clean-checkout engine CI

The independent runtime-engine workflow uses a clean full-history Linux x86_64 checkout, pinned actions, Node 24.19.0, npm 11.9.0 (archive SHA-512 compared with C02 lock), Rust/Cargo 1.99.1 and locked Cargo dependencies. OS sha256sum and Node OpenSSL versions are logged. C02 resource verification remains a separate strict CI gate. No source execution or scan admission.

Run after installing the pinned prerequisites: `npm run setup`; `cargo test --workspace --locked`; `npm run test:engine`; `npm run test:runtime`; `npm run test:browser`. For the complete CI harness use the exact npm CLI path in C06_NPM_CLI, an operator-created private **2 MiB tmpfs** in C05_DISK_FULL_ROOT (never a normal or shared filesystem), a positive C06_REVISION, and `node scripts/runtime-ci.mjs`. CI creates/unmounts that isolated volume automatically. Install the locked Playwright browser before running. Do not fill an ordinary disk.

Required collection: Cargo workspace discovery and actual execution (CLI/core/unit/integration), tests/web/local-launch.test.mjs, all tests/contracts/*.test.mjs (storage separate), tests/runtime/*.test.mjs, C02 resource tests, explicit actual ENOSPC marker and browser suite including the real CLI-exported report. Missing named suites, zero/insufficient counts, skipped/todo Node tests, failed tests or missing ENOSPC marker fail the workflow. Existing C03–C05 tests remain intact. The harness records actual stdout/stderr and SHA-256 per suite and fixture. The source inventory comes from the full-history verifier; scanner_ready remains false.

An ephemeral Ed25519 key signs the exact evidence payload after all required suites succeed. Verification requires a separately supplied trusted public key, exact expected source/tree/revision, expiry and a monotonic accepted revision; missing/altered log or fixture bytes, wrong key, stale/replayed/expired revision fail closed. Tests use real crypto and real storage. The public key uploaded with an artifact is not by itself an external trust anchor; this is an integrity exercise and CI evidence, **not** a maintainer signature or production release attestation. C35 handles release signing. No durable revision acceptance service or public write API is added. GitHub workflow results and source-bound evidence remain the acceptance authority.

C07: cargo test -p cipherlint-cli --locked --test exit_codes runs the actual process-boundary suite; runtime discovery requires its named tests, at least 23 Rust tests and six browser tests. C07 fixture identities are included in the signed ephemeral proof.

C07 also requires tests/runtime/cli-contract.test.mjs, checking actual Rust CLI outputs against the browser schema/semantics, including typed errors and contradictory outcomes. Runtime Node suite minimum is nine.

C07 regression hardening: explicitly release the file writer lock on normal/error scope exit before closing its descriptor, including when another concurrent process temporarily retains the same open file description. The retained-descriptor test is mandatory; the real ENOSPC test remains enabled in both the workspace and separate isolated run.

C08: cargo test -p cipherlint-core --locked --test files; mandatory runtime discovery tests/runtime/discovery.test.mjs; runtime proof requires at least 31 Rust tests, 11 runtime Node tests, seven browser tests and C08 fixture hashes.

C09: cargo test -p cipherlint-parsers --locked --test php; actual PHP reference fixtures, AST spans/parents, invalid encoding, unsupported grammar nodes and bounds; runtime proof requires at least 38 Rust tests, 13 runtime Node tests, eight browser tests and C09 fixture hashes.

C10: shared frontend extraction, cargo workspace includes Python tests, both PHP/Python CLI and browser integration. Mandatory discovery, minimum 45 Rust tests, 15 runtime Node tests, nine browser tests, C10 fixtures and storage parent alias regression.

C11: actual mixed-language CryptoIR and source range tests, malformed/unsupported, redaction, bounded extraction, no source execution and restart preservation. Runtime CI requires 49 Rust tests, 17 runtime Node tests, ten browser tests and C11 fixture hashes.

C11 regression: synchronous process tests redirect exact input through a private temporary stdin file to avoid an EPIPE race when the executable correctly rejects before reading (notably pre-cancellation). Actual pipe interruption and deadline tests remain enabled; exit and typed cancellation code are asserted. No product error or test failure is suppressed.

C12: Rust tests for literal/entropy/hash provenance, alias chains, overwrite, scope, control barriers, shadowing, bounds and cancellation; actual CLI/browser and restart tests. Runtime proof requires 54 Rust, 19 runtime Node, 11 browser tests and C12 fixture digests.

C13: required compiler tests, actual rule evaluation on C12 data flow, CLI digest admission, browser recomputation and restart checks. Runtime proof requires 60 Rust, 21 runtime Node, 12 browser tests and C13 fixtures.

C14: required reference corpus and direct key-sink tests, nonsecurity negative, unknown provenance, deterministic findings, actual CLI/browser and restart checks. Runtime proof requires 66 Rust, 23 runtime Node, 13 browser tests and C14 fixture digests.

C15: hardcoded key, fixed AEAD nonce and repeated same key/nonce, fresh nonce and non-AEAD negatives, shadowing and PHP tag by-reference invalidation, cancellation/restart/privacy. Runtime proof requires 75 Rust, 25 runtime Node, 14 browser tests and C15 fixture hashes. Cumulative review required.

C15 active lock inventory is verified against all workspace registry packages, with actual checksum/source mutation tests (10 resource tests).
