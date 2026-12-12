# CipherLint

[![Contracts](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/contracts.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/contracts.yml) [![Runtime](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/runtime.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/runtime.yml) [![Package](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/full-package.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/full-package.yml)

Open-source, local-first cryptographic candidate analysis for PHP and Python. CipherLint combines a bounded Rust CLI, offline rules, deterministic finding identities, JSON/SARIF exports, private local report storage and a React report viewer. [Apache-2.0](LICENSE).

**Status: usable local development candidate, not a published OSS v1 or an independently audited general-purpose security scanner.** C30 established clean-clone usage, C31 reproducible packaging on the tested host, C32 direct-loopback boundaries and C33 scoped Chromium keyboard/viewport compatibility. [C39 candidate evidence](docs/evidence/C39.json) · [C40 publication gate](docs/release/C40-HANDOFF.md) · [Roadmap](plans/COMMIT_ROADMAP.md).

## Quick start

Tested profile: Ubuntu 24.04 Linux x86_64/glibc, Node 24.19.0, npm 11.9.0, Rust/Cargo 1.99.1 via rustup, Git, C compiler/linker, Python 3 for build/verification, GNU coreutils. See [installation](docs/engineering/CLONE_TO_RUN.md) for preparation and offline prerequisites.

~~~sh
git clone https://github.com/Parsa-Emami/Cipherlint.git
cd Cipherlint
npm run setup
npm start -- --port 0
~~~

Open the exact loopback URL printed by the supervisor. Use another terminal at the repository root for the [tested first scan](docs/release/USER_GUIDE.md). Do not expose the loopback service via a tunnel or proxy. Browser imports reports; it does not accept source uploads or run scans. No required cloud service, account, database, public domain, or PHP/Python interpreter for scanned code.

## What to read

- [User guide and CLI reference](docs/release/USER_GUIDE.md) — scan, findings, SARIF, policy, baseline, storage, recovery.
- [Full package candidate](docs/release/ARTIFACTS.md) — engine and viewer, checksums, source, SBOM and notices; see the separate [signed candidate workflow](docs/release/SIGNED_CANDIDATE.md).
- [Architecture and trust boundary](docs/architecture/ADR-0003-open-source-local-first.md) · [deployment](infra/deployment.md) · [limits](docs/engineering/BUDGETS.md) · [UX compatibility](docs/engineering/UX_COMPATIBILITY.md).
- [Local privacy, data lifecycle and recovery](docs/release/SERVICE_POLICY.md) · [Maintenance and supported profiles](docs/release/MAINTENANCE.md).
- [Security and vulnerability reporting](SECURITY.md) · [Support](SUPPORT.md) · [Contributing](CONTRIBUTING.md) · [Open-source contract](OPEN_SOURCE.md) · [Third-party notices](THIRD_PARTY_NOTICES.md).
- [CI integrity](docs/engineering/CI_SOURCE_INTEGRITY.md) · [release definition of done](docs/release/DEFINITION_OF_DONE.md) · [فارسی](docs/ROADMAP_FA.md).

No finding is not proof of safety; incomplete analysis is never a clean result. Evidence and support are scoped to the demonstrated local profile; no public hosted scanner, real mobile certification or signed published release is claimed.

## Development

~~~sh
npm run plan -- status
npm run plan -- next
npm run check
~~~

Read [AGENTS.md](AGENTS.md) and [execution contract](docs/agents/EXECUTION_CONTRACT.md). C35/C40 cumulative reviews remain mandatory. Do not modify protected DB schemas, migrations, .env or Dockerfiles.
