# C19 JSON and SARIF export

Run the existing `cipherlint findings-digest` to obtain the bundle digest, set it in the versioned config, and run `cipherlint check-findings --config - --root DIR --format json|sarif`. JSON is the unchanged C18 versioned stable-findings contract; SARIF is a deterministic projection of that same local candidate report. Exit 0 means bounded candidate evaluation completed, 3 means partial/incomplete, and 2/4 indicate explicit invalid/limit/cancel errors as before. Write stdout to a caller-managed file if desired. No source execution, network, or existing report overwrite in runtime export.

SARIF 2.1.0 includes sorted reporting descriptors, rule IDs/indices, severity/error mapping, stable fingerprints, explanation, remediation, fact links, disposition, coverage and rule-pack identities. Explicit test suppression stays visible and is marked under review, not authenticated authorization. The primary and related locations have workspace-relative URI paths and exact byte ranges; byte columns are properties, not falsely labeled as Unicode SARIF columns. A partial report is marked executionSuccessful=false. The browser may export a previously validated C18 report without network access; it cannot establish source authenticity or an unknown engine build version. CLI version is the actual local engine package version.

## Independent official schema validation

The official OASIS SARIF 2.1.0 Errata 01 Draft-04 schema is pinned to upstream commit 1742a253eb654bf8a4ed7c60eaef7412b2c23553, Git blob 0f58372b548f60c84d20fca77687435e71b3b3a3, SHA-256 c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e. The upstream document has OASIS terms; it is **not** redistributed as Apache-2.0 or required at runtime. CI/developers fetch the public schema verbatim only for independent validation (not user reports). The development provider is Python jsonschema (MIT); the actual provider version is recorded by CI, not an unpinned runtime dependency. The provider and exact upstream bytes must be available or acceptance fails explicitly.

`/usr/bin/python3 scripts/validate-sarif.py --fetch /tmp/cipherlint-sarif-schema.json`
`/usr/bin/python3 scripts/validate-sarif.py --schema /tmp/cipherlint-sarif-schema.json < report.sarif`

The independent schema validator tests actual CLI and browser-equivalent emitted logs, including negative schema mutations. Runtime export uses the bounded typed profile and does not claim to be a general SARIF validator. GitHub Code Scanning structural compatibility is tested locally; no real upload, live GitHub fingerprint reconciliation, or independent security certification is claimed. Custom fingerprints preserve CipherLint IDs; GitHub may compute its own alert fingerprints. Core scanner readiness remains false.

CI uses a temporary schema directory outside the uploaded evidence artifact and removes it after validation. For offline developer runs supply a previously checksum-verified upstream file with `C19_SARIF_SCHEMA=/absolute/path npm run test:runtime`; validation itself is offline. The upstream file is not packaged or published by CipherLint.
