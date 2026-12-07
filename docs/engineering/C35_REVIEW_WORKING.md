# C35 cumulative review — working record, NOT final acceptance

Reviewed actual AGENTS.md, execution contract, ADR-0003, C35 card and historical C30 review; inspected current Cargo workspace, CLI entrypoint/storage adapter, portable repository, local web supervisor and HTTP boundary, toolchain lock, CI source-bound proof and clone-to-value acceptance. No independent approval. The remaining source layers require cumulative examination before docs/reviews/C35.json can be marked passed.

| Finding | Severity | Disposition |
|---|---|---|
| C35-W01: C31 checksum alone does not authenticate publisher | high | Ed25519 signature and out-of-band pinned SPKI fingerprint implemented; new CI pending |
| C35-W02: Caller-supplied floor could reset on restart | high | Private persisted atomic revision authority added; prior CI passed two revisions |
| C35-W03: Crash after generation rename stranded valid orphan | high | Exact captured signed bytes and payload revalidation before resuming; new SIGKILL regression pending |
| C35-W04: Active payload was not checked on status | high | Recheck archived digest, identity and extracted files/modes; new negative pending |
| C35-W05: Earlier test used identical artifact and report across revisions | high | Build fixed accepted C33 source and current source; create a separate actual post-upgrade scan report, verify previous reader and forward-signed rollback; new CI pending |
| C35-W06: Root or volume rollback and arbitrary format changes outside local trust model | medium | Documented limitation; operator confirms compatibility, no old authority or data restore |
| C35-W07: Maintainer production trust root not provisioned | medium | Offline signing utility, independently distributed fingerprint; no production key or publication claimed |

Eight review dimensions remain open for final source-bound evidence: architecture-boundaries, domain-correctness, security-privacy, data-integrity-recovery, concurrency-resource-bounds, dependencies-licenses, tests-ci-regressions, documentation-release-claims. Historical C30 review and C31–C34 evidence are inputs, not a substitute for current-source review. No passed review JSON or C35 phase evidence until actual CI, complete scope and unresolved high findings disposition.
