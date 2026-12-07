# Mandatory cumulative review gates

Owner-required: C05, C10, C15, C20, C25, C30, C35, C40. Review the entire active implementation accumulated since C01 (archived legacy excluded but verify it is not imported). Review architecture and boundaries, domain correctness, security/privacy, filesystem and recovery, concurrency/resource bounds, dependency and license inventory, CI/negative tests, documentation and release claims. Inspect actual source, not only PR stats. Record findings (severity, path, issue, remediation/status), tested commit/source identity, scope and limitations in docs/reviews/Cxx.json. Critical/high findings must be resolved or block verification; medium/low issues need explicit disposition. Re-run relevant regression tests after fixes. Review must be anchored to the same source identity as phase evidence. A self-review is not independent approval; state reviewer type truthfully. No automatic claim of perfection. The Node and Python plan validators enforce review evidence for these eight checkpoints.

Review evidence must contain tested commit/tree, reviewer type, meaningful scope, unique finding IDs, recognized severity and explicit disposition, and nonempty successful command records. Critical/high must be resolved; medium/low may be explicitly documented or deferred. Review source identity is the historical tested candidate, not the later evidence-only state.

C15 hardening: both plan validators require the canonical phase evidence path and exact tested_commit/tested_tree equality between the passed phase evidence and its review, in addition to the shared source identity. This is metadata consistency, not a substitute for actual CI proof.

## Enhanced gates (C20, C25, C30, C35, C40)

Mandatory metadata: `coverage_from: "C01"`, `coverage_through: "<checkpoint>"`, and `checks` with exactly one record per dimension below. Each has `id`, `status` ("passed" or "documented_limitation") and a nonempty `evidence` string describing inspected paths, actual command results or explicit not-yet-applicable scope. Documented limitations cannot excuse unresolved critical/high findings. Review findings retain the existing strict source-bound schema.

- architecture-boundaries
- domain-correctness
- security-privacy
- data-integrity-recovery
- concurrency-resource-bounds
- dependencies-licenses
- tests-ci-regressions
- documentation-release-claims

C40: review the complete release candidate before maintainer-authorized publication. Verify the installed artifact and source/manifest identity after publication; final review/evidence must refer to the exact tested source. No claim of independent review unless actually performed. Existing C05/C10/C15 historical evidence remains unchanged.
