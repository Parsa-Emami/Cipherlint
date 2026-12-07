# Local service and privacy policy (C38)

Scope: CipherLint's bounded, single-account local candidate on the tested Linux x86_64/glibc profile. No hosted scanner, account, subscription, paid core capability, or public runtime endpoint is required. This is a description of implemented behavior, not a privacy certification, legal opinion, public release, or service-level agreement. See [security](../../SECURITY.md) and [deployment boundary](../../infra/deployment.md).

## Data locations and ownership

| Data | Location and behavior |
| --- | --- |
| Source and configuration | Operator-selected local scan root and input configuration; reads only, no execution of scanned PHP/Python; CLI outputs to stdout/stderr. No compulsory source upload. |
| Reports and SARIF | Operator-selected redirected files or browser download destination. May contain relative paths, findings, metadata and source digests; treat as sensitive. |
| Portable report store | Explicit absolute operator-selected root (parent must exist and resolve without symlinks); owner-private 0700 directory, 0600 writer lock, canonical manifest.json, content-addressed blob-<sha256> and transient blob.stage / manifest.stage. No database or default central report store. |
| Baseline | Operator-selected local input/export; contains a secret MAC key; retain separately with owner-only 0600 permissions, never commit or upload it. |
| Browser | Typed imported results in tab memory; Clear preview or close/reload clears the preview, not downloaded files, OS caches, browser history or other copies. No application local/session storage persistence of the accepted workflow. |
| Build/install | Checkout target/, dist/, node_modules/ and operator npm/Cargo caches; source archive, ZIP, signed evidence, public key and installer authority (state.json, release-N and private staging) live at explicit chosen locations. Never put report data inside release generations. Keep signing private keys off consumer machines. |
| Diagnostics | Local terminal and loopback readiness metadata. Host logs, shell history, browser and OS behavior remain outside application control. |

Dependency installation and builds may contact pinned upstreams; the local analysis and viewer do not require transmission of source or reports to a service. Do not tunnel, proxy, or publicly bind the loopback service. Same-UID/root, browser extensions, OS compromise, shared hosts and filesystem backups are outside the trust guarantee. Do not assume encryption at rest; use suitable OS protections and encrypted backups.

## Retention, export and deletion

- No automatic report TTL, purge schedule, per-record delete API, remote account erasure, or background retention service exists. The user controls retention of exports, stores, baselines and installer generations. Report-store grants expire after 30 seconds and are single use; this is not report retention.
- Store bounds: 1,048,576 bytes per report; 16,777,216 logical bytes across receipts (including duplicate content references); 128 records; 262,144-byte manifest. Browser preview limit is 1 MiB. Capacity is not a retention policy: reaching a cap fails closed, not eviction.
- Export via validated CLI storage get or supported JSON/SARIF viewer downloads. A single report export is not a complete store or baseline backup. Do not use a filtered visual display as the exported authoritative dataset.
- For removal, stop all writers and the local supervisor, inventory the exact operator-owned location and all copies, verify required exports/backups and obtain explicit owner authorization. The owner can remove an entire retired store or individual independently exported files using OS file management. There is no supported in-place per-record deletion; never manually edit manifest/blob files or remove an active authority. To retain selected records, verify and import their exports into a fresh private store, compare readback, then retire the old store only with explicit owner authorization. No automatic deletion on upgrade. Retained copies, journal, snapshots, backups, SSD wear leveling, OS trash and forensic remnants are outside application control; no physical secure-erasure guarantee.
- Retain the current installer revision authority and latest accepted data. Never restore older state.json, manifest or data over newer accepted authority. See [signed candidate recovery](SIGNED_CANDIDATE.md).

## Backup, restart and recovery

Follow the [tested guide](USER_GUIDE.md) with a trusted separately retained SHA-256 of each export. Stop writers, retain original bytes and a consistent whole-store backup under owner control; a report-only export is not full-store certification. Verify the export digest and report schema; import into a new private store and read back exact bytes. Preserve baseline input/key separately and re-evaluate against the actual source and rule digest. A bad hash or schema is not repairable by stripping fields. No automatic rollback or backup overwrite.

The local store publishes one canonical manifest after staged/hash-checked bytes and directory flush. Reopening validates every accepted reference before reconciling only known unreferenced store-owned stage/blob files. Readiness is observational; it does not reconcile files. On writer_busy, disk_full, storage_limit, corrupt_store, provider_unavailable or commit_uncertain, stop/reopen or diagnose safely; do not edit the manifest, bypass the provider, evict data or retry indefinitely. If acknowledgement was lost, reopen and repeat the exact operation ID, object ID and bytes once; an accepted receipt is returned without another generation. Conflicting bytes or object IDs are rejected. If uncertain after that attempt preserve the store and seek support. Tests cover process interruption, not physical power loss, malicious same-UID, distributed storage or restoration of a rolled-back volume.

## Support and limits

Supported profile and maintenance: [MAINTENANCE.md](MAINTENANCE.md). Ordinary issues: [SUPPORT.md](../../SUPPORT.md); vulnerabilities: [SECURITY.md](../../SECURITY.md). Share only synthetic/redacted reproductions, never private reports or keys. Support, fixes and maintenance are best effort; no SLA, guaranteed availability, guaranteed response time, security warranty or promised physical deletion.

## C38 observed acceptance

Actual SIGKILL at staged, blob-published, manifest-staged, manifest-published and lost-ACK boundaries passed with exact prior/new generations and no duplicate. Record quota 128 and 16 MiB logical quota passed; isolated real ENOSPC and all 33 browser regressions passed in runtime-engine. Signed different-engine rollback preserved the newer report. See [C38 source-bound evidence](../evidence/C38.json); final repository-wide CI/merge remains separate.
