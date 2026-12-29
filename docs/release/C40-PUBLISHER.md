# First signed public release: C40

Status: implementation of a fail-closed publisher; no public release, successful production signing or C40 acceptance is implied.

The first public distribution tag is `v1.0.0`; the tested engine and archive retain their separately versioned 0.1.0 compatibility contract. Only the tested Linux x86_64/glibc local profile and Node 24.19.0 runtime are supported. The full archive contains source, SBOM, notices, viewer and CLI. No public hosted scanning, source upload, security guarantee or independent audit is claimed.

## Owner-controlled release authority

Use the GitHub environment `c40-publication`, restricted to the exact main branch, with maintainer approval and administrator bypass disabled. Provision the Ed25519 private key only as the encrypted environment secret `C40_ED25519_PRIVATE_KEY` using an owner-controlled secure channel (never in Git, a public artifact, an issue, or a chat). Set the environment variable `C40_TRUSTED_FINGERPRINT` to the separately recorded SHA-256 fingerprint of the public SPKI DER key. The protected sign job verifies this anchor, writes the key only to an owner-private temporary file, and deletes it after signing; other jobs do not receive the secret. Retain a secure owner-controlled recovery copy or explicitly document key rotation with a new independently trusted fingerprint. Never overwrite an accepted signature or silently rotate a trust anchor. Publish the fingerprint independently of the archive, e.g. via the maintainer's verified site or verified project source.

## Candidate and dispatch

1. Merge and test the publisher itself first. Freeze the exact green main push commit/tree, not a PR run's synthetic merge commit. Require all ten current push runs on that commit. Configure branch protection to require the 13 unambiguous GitHub Actions job checks covering these ten workflows; job display names are unique across the workflows. The full-package artifact must have passed reproducibility, actual crash/disk and signed rollback acceptance, packaged reference fixtures and browser.
2. Complete all eight C01–C40 review dimensions, record and remediate actual findings in `docs/reviews/C40.json`, referencing that exact source commit/tree and source identity. Only review and public signature/session metadata may follow the freeze; any implementation change requires a new candidate.
3. Record the independently observed ZIP SHA-256 and signer fingerprint. Dispatch `C40 signed public release` from main with the exact candidate SHA, archive SHA-256, signer fingerprint and confirmation `publish-v1.0.0`. The review and latest ten exact successful main-push workflow runs gate access to signing. The live OSV batch query of all active locked Cargo/npm dependencies must report no advisories both before signing and immediately before publication; missing or incomplete responses block. The package is downloaded from its verified full-package workflow; it is never rebuilt/replaced in the publisher.
4. Approve the environment's signing job. A fresh read-only job verifies the detached signature against the pinned fingerprint, installs the exact bytes, runs all five reference fixtures, SARIF/identity, replay and restore/baseline checks, cancellation and no-source-execution test, then runs the relocated browser. Separate approval gates the write-token publish job.
5. On the first attempt the publisher requires a clean release list and no existing v1.0.0 tag. It checks the frozen CI evidence and the latest CI status. It creates one draft, downloads the eight assets by immutable ID, compares every byte, and rechecks the branch, draft ID, target, asset IDs, sizes and digests. It publishes by that numeric ID. The anonymous install job then downloads the public bytes, checks the tag and signature, reinstalls and repeats the core task on a fresh host.
6. Record the observed public release URL, exact tag, assets, trusted signer, run URLs and fresh public-install log in `docs/evidence/launch.json`, `docs/evidence/C40.json` and `docs/release/RELEASE_MANIFEST.json`. Only then update `plans/progress.json` and the session handoff. Do not confuse the preflight or signed candidate with published-install evidence.

The initial publisher supports the first release only; future signed updates and rollback remain bound to the monotonic signing revision and actual compatibility proof in [SIGNED_CANDIDATE.md](SIGNED_CANDIDATE.md). Audit and adapt the workflow before subsequent version publication.

## C40A — recover an interrupted first publication

Inspect the failed job, the protected environment approvals, the release and its asset list. When the original signed artifact is still retained, use **Re-run failed jobs** on that same workflow run. Keep the signed bytes and the reviewed head fixed. The environment still requires approval. A new dispatch has a different run ID and cannot adopt the old draft.

The read-only checker accepts a complete draft only when the exact run URL, source, title, release notes, bot author, eight asset names, sizes and server SHA-256 digests match. A missing reply after publication takes the verification-only path with the exact public tag. It never sends another edit for a public release. The fresh public install still has to succeed.

Stop for maintainer investigation on a partial upload, changed main, missing digest, expired artifact, unexpected release, changed tag or mismatched content. Preserve the evidence. There is no fallback that overwrites assets, deletes drafts or moves tags. A failed public check remains a release incident. This procedure supplies no independent review or production signature by itself.

## CI attempt identity

The gate records the positive attempt number alongside each of the ten workflow run IDs.
A successful rerun can retain its previous ID. The manifest therefore carries both
`required_runs` and `required_attempts`. A changed attempt makes the fresh manifest
comparison fail before publication, even if its result is green. Review the new
package and CI evidence before a fresh dispatch. If a draft already exists, follow
the recovery restrictions above and preserve its assets. Rerunning only the
publication workflow does not change the ten candidate push runs.
