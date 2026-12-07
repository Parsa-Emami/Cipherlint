# Open-source maintenance and dependency policy (C38)

## Supported profiles

- Current main and the exact accepted local candidate; Ubuntu 24.04 Linux x86_64/glibc, trusted single local OS account, direct loopback, bounded PHP/Python syntactic analysis, bundled Tree-sitter grammars and offline rules. Browser compatibility is scoped to tested Chromium viewports and keyboard paths, not mobile/screen-reader certification.
- Source build: Git, Node 24.19.0, npm 11.9.0, Rust/Cargo 1.99.1 via Rustup, C compiler/linker, Python 3 and GNU coreutils. The immutable full candidate uses the compatible runtime prerequisites described in [ARTIFACTS.md](ARTIFACTS.md). Exact pins and upstream provenance are in [toolchain-lock.json](../engineering/toolchain-lock.json), Cargo.lock and package-lock.json.
- C28 constrained target 2 vCPU / 2048 MiB RAM / 4096 MiB free disk applies to the measured synthetic workload, not all workloads or full install/backup sizing. Allow space for dependencies, build, reports, retained releases and backups. C36 independent host results are measurements, not an SLA.
- Windows/macOS, other architectures, remote/shared filesystems, public ingress, multi-tenant service, untested provider versions, arbitrary historical format transitions and historical legacy/v7 are not certified. No supported public release or production signer is claimed until authorized release gates.

## Dependency and change management

Review changes on an issue/PR basis and when upstream security advisories or compatibility failures are identified; triage severity and actual reachability, document affected versions, mitigation and residual risks. Best effort, no guaranteed review cadence, support horizon, fix date or CVE. Current main is the supported development line; no automatic update or implicit maintenance of all historical snapshots.

Before accepting any dependency, rule, tool or grammar update, verify official upstream origin, exact version, digest/integrity and redistribution license; update relevant lock/inventory and notices/SBOM together. Reject unknown/restricted required resources and unpinned builds. Do not auto-apply an unreviewed upgrade or weaken the scan rules to pass tests. Use locked offline build checks after resource preparation. Review transitive changes, license compatibility, actual vulnerabilities and provider/API behavior; do not claim a live vulnerability audit unless actually run and recorded.

For changes affecting accepted data or runtime: retain current reader and verified exports; run targeted actual engine, storage, browser, clean-clone, provider outage, crash/ENOSPC, replay and signed package upgrade/rollback acceptance plus all current CI gates. Record source-bound commands/exits, fixture identities, observed failures and remediation. Do not mark a phase verified from static docs or mocks. Follow mandatory cumulative review gates and [release definition of done](DEFINITION_OF_DONE.md). Production signing and public release require later explicit authorization; maintain independent trusted fingerprint distribution. No paid dependency or hosted subscription required for core features.

## Support and lifecycle

Use [SUPPORT.md](../../SUPPORT.md) for ordinary defects and [SECURITY.md](../../SECURITY.md) for private vulnerabilities. Maintainer triage, fixes and releases are best effort; no SLA, uptime commitment, guaranteed patch timeline or bounty. Document compatibility changes, deprecation and migration advice before accepting an incompatible change; never restore stale data over newer accepted state. Existing installations and local data remain operator-controlled. No automatic telemetry or deletion service is introduced by this policy. [Local privacy, retention and recovery](SERVICE_POLICY.md) describes current user responsibilities and limits.
