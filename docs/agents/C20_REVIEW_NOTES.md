# C20 cumulative review working notes (not acceptance evidence)

Reviewer: implementation-agent self-review. Scope: C01–C20 active source, selected contracts, build/provider pins, prior source-bound evidence and new regression paths. No independent approval.

## Findings and dispositions to verify

- C20-R01 (high, domain correctness): C16 module import evidence did not cover loop target rebinding or escaped aliases. The candidate is now unresolved when the identifier escapes the exact supported direct-call profile; dedicated Rust regression added.
- C20-R02 (medium, resource bounds): discovery received a fresh full duration after rule pack admission, extending the caller's configured deadline. Pass remaining duration instead. Verify existing deadline/cancel tests again.
- C20-R03 (medium, privacy): a raw source digest would permit guessing low-entropy content. C20 uses a per-workspace secret keyed MAC instead, no key/raw bytes in output; known-answer and changed-source tests. Protect stdin, key, process memory and rationale; not independent authorization.
- C20-R04 (medium, bounded analyzer scope): syntax subset and candidate semantics do not constitute full scanner coverage; unknown library calls and dynamic behavior remain out of scope. Keep scannerReady=false and explicit incomplete results for detected gaps. C21/C24/C25/C30 retain their acceptance contracts.
- C20-R05 (medium, trusted local filesystem/provider): private report storage assumes a trusted operator-owned root and parent, not hostile same-account filesystem writers. OS digest subprocess is trusted and cancellation checks surround provider calls, not a measured hard wall-clock kill guarantee. C21/C27/C28 must evaluate runtime/hostile resource bounds.
- C20-R06 (medium, interoperability): C19 stable-finding JSON/SARIF is retained; baseline outcomes are a distinct local JSON contract. Reject --baseline with SARIF rather than silently remove expiry/suppression state. No live GitHub Code Scanning claim.
- C20-R07 (medium, release provenance): signed runtime proof uses ephemeral CI key, not a release trust anchor; official SARIF schema pinned but external development-only validator observed, not bundled. C35/C39/C40 remain mandatory.

Review record docs/reviews/C20.json must be bound to actual tested source and cannot be marked passed before all mandatory scope is assessed and regressions pass.
