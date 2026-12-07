# Security policy

## Supported scope

CipherLint is a locally usable development candidate, not a published stable release. The demonstrated platform is Ubuntu 24.04 Linux x86_64/glibc with pinned toolchain, direct loopback HTTP and bounded PHP/Python CLI. No hosted scanner, production SLA, independent security certification, or guarantee of absence of vulnerabilities. Report defects in current main or the exact candidate commit/package digest; historical snapshots are not maintained security release lines. Signed release and upgrade trust are C35; publication is C40.

## Private vulnerability reporting

Preferred channel: [GitHub private vulnerability reporting](https://github.com/Parsa-Emami/Cipherlint/security/advisories/new) (Security → Advisories → Report a vulnerability). **Enabled: repository-owner confirmation recorded on 7 December 2026.** If the private form is not available, do not post vulnerability details or attach data in a public issue. Wait for an owner-confirmed confidential contact; a non-sensitive request for a private contact may be opened without technical details. GitHub public issues are not an alternative for confidential disclosure. Do not send details to a guessed email or GitHub no-reply address.

The repository owner confirmed the enabled setting in Settings → Advanced Security → Private vulnerability reporting (the Disable control was visible). A separate non-maintainer session and actual advisory submission have not been tested. If the form is unavailable, use the confidential-contact fallback above; never disclose details publicly. See [C34 acceptance evidence](docs/evidence/C34.json).

In a private report include affected commit/version, minimal synthetic reproduction, expected versus observed result, impact, environment and suggested mitigation if available. Remove secrets, user data and unrelated source. Do not access others' systems or data. Prefer coordinated disclosure; avoid publishing exploitable details before mitigation. Maintainer triage is best effort: acknowledge, reproduce, assess severity/scope, prepare fixes and regression evidence, coordinate disclosure and credit with reporter. No guaranteed response timeline or bounty. Do not promise a fix date or claim a CVE has been assigned.

## Boundaries

The trusted local OS/account and installation are prerequisites. The CLI reads source without executing it; viewer imports typed report metadata without upload. The local HTTP service is not a multi-user authorization boundary; no proxy/tunnel/public binding. Findings and digests are sensitive, imported results are not authenticated, incomplete coverage never means clean. Resource limits are bounded per process/socket; no distributed denial-of-service claim. See [deployment](infra/deployment.md), [user guide](docs/release/USER_GUIDE.md), [support](SUPPORT.md) and [license](LICENSE).

See [local privacy and retention](docs/release/SERVICE_POLICY.md) and [maintenance policy](docs/release/MAINTENANCE.md) for supported data lifecycle, dependency review and best-effort support limits.
