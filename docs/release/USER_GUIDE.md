# CipherLint local user guide

## 1. Install

Use the supported Linux x86_64/glibc profile and pinned toolchain in [clone guide](../engineering/CLONE_TO_RUN.md). Run npm run setup from a fresh checkout. Use npm run doctor to inspect actual readiness. The installed full candidate alternative is described in [ARTIFACTS.md](ARTIFACTS.md); verify its expected SHA-256 from a trusted separate channel. A checksum does not authenticate the publisher. No published signed v1 exists yet.

## 2. First scan — executable reference walkthrough

Run the following block from the repository root after setup. It uses only repository-owned synthetic sources. The private temporary directory is printed and intentionally retained for importing and recovery; do not execute the fixtures. Do not use the directory of a real project for this tutorial.

<!-- C34-WALKTHROUGH-BEGIN -->
~~~sh
set -eu
umask 077
work=$(mktemp -d)
engine="$PWD/target/debug/cipherlint"
mkdir "$work/src"
"$engine" --version
digest=$("$engine" findings-digest)
node -e 'const fs=require("node:fs");const cfg=JSON.parse(fs.readFileSync("tests/fixtures/cipherlint/C18/config.json","utf8"));cfg.rule_pack_digest=process.argv[1];cfg.request_id="c34-guide";cfg.limits.max_files=128;cfg.limits.deadline_ms=20000;process.stdout.write(JSON.stringify(cfg)+"\n")' "$digest" > "$work/config.json"
"$engine" validate input < "$work/config.json"
cp tests/fixtures/cipherlint/C01/unsafe.py "$work/src/case.py"
rc=0
"$engine" scan --config - --root "$work" < "$work/config.json" > "$work/report.json" || rc=$?
test "$rc" = 1
"$engine" validate result < "$work/report.json"
"$engine" check-findings --config - --root "$work" < "$work/config.json" > "$work/findings.json"
"$engine" check-findings --config - --root "$work" --format sarif < "$work/config.json" > "$work/findings.sarif"
rc=0
"$engine" policy --report - --fail-on high < "$work/report.json" > "$work/policy.json" || rc=$?
test "$rc" = 1
"$engine" storage put "$work/store" guide-op guide-report < "$work/report.json"
"$engine" storage get "$work/store" guide-report > "$work/restored.json"
cmp "$work/report.json" "$work/restored.json"
sha256sum "$work/report.json" > "$work/report.sha256"
sha256sum --strict -c "$work/report.sha256"
"$engine" storage put "$work/recovered-store" restore-op guide-report < "$work/restored.json"
"$engine" storage get "$work/recovered-store" guide-report > "$work/recovered.json"
cmp "$work/report.json" "$work/recovered.json"
cp tests/fixtures/cipherlint/C01/safe.py "$work/src/case.py"
"$engine" scan --config - --root "$work" < "$work/config.json" > "$work/safe.json"
cp tests/fixtures/cipherlint/C01/invalid.py "$work/src/case.py"
rc=0
"$engine" scan --config - --root "$work" < "$work/config.json" > "$work/invalid.json" || rc=$?
test "$rc" = 3
rc=0
"$engine" scan --config - --root "$work" --cancel < "$work/config.json" > "$work/cancelled.json" || rc=$?
test "$rc" = 4
printf 'C34_GUIDE_WORK=%s\n' "$work"
~~~
<!-- C34-WALKTHROUGH-END -->

Expected: one weak-rng-key-generation candidate for the unsafe sample; zero for safe; failed/incomplete coverage with syntax diagnostic for invalid; cancellation exit 4. The command deliberately captures policy exit 1 rather than mistaking it for a process failure. Report, detailed findings, SARIF and policy are distinct formats. Only the report contract is accepted by storage put. The config specifies relative targets and pins the rule bundle. Never widen a scan root to a home directory or unrelated filesystem.

## 3. View and export

From the repository root, run npm start -- --port 0 and open the printed http://127.0.0.1 URL. In Workspace, select Choose JSON file and open the report.json or findings.json from C34_GUIDE_WORK. Use Tab/Enter, Skip to content, search, severity/language/rule/disposition filters, Finding Details or Finding Table. The table scroll region can be focused with Tab and scrolled using arrow keys. Details contain relative paths, explanation, remediation and evidence spans (when recorded). A typed stable-findings report supports Download JSON and Download SARIF 2.1.0; the export is the entire report, not the filtered rows. CLI SARIF is for compatible external consumers, not a browser import format. Imported evidence is not authenticated. Historical C05 report v1 remains readable; future unsupported versions are rejected. Clear preview returns focus to the file input. Empty, failed, cancelled and oversized imports remain explicit, and failed imports retain the previous preview. Close/reload the tab to clear memory.

## 4. CLI reference

The executable in a source checkout is target/debug/cipherlint; use the installed executable for a packaged CLI. Run --help for exact current syntax.

| Command | Purpose |
| --- | --- |
| --version / --help | Engine version and supported CLI |
| findings-digest | SHA-256 of active compiled-in rule bundle |
| validate input / result | Strict v1 JSON from stdin |
| scan --config - --root DIR [--fail-on LEVEL] [--cancel] | Bounded local report and policy exit |
| policy --report - [--fail-on LEVEL] [--cancel] | Evaluate imported result metadata, not authenticity |
| check-findings --config - --root DIR [--format json or sarif] [--ignore PREFIX] [--cancel] | Detailed stable findings, optional SARIF |
| check-findings --config - --root DIR --baseline | Keyed expiring exceptions using baseline envelope from stdin; not combined with SARIF |
| discover / parse-php / parse-python / crypto-ir / data-flow | Bounded intermediate analysis; same config/root arguments |
| evaluate-rules / check-randomness / check-key-nonce / check-hash-kdf / check-tls | Candidate rule analysis; same config/root arguments, command-specific pack digest |
| compile-rules --pack - or builtin or randomness or key-nonce | Declarative pack validation; no source execution |
| tls-digest / hash-kdf-digest | Specific rule-pack digests |
| storage put ROOT OP OBJECT / storage get ROOT OBJECT | Private immutable validated report bytes |
| diagnose [--store ROOT] | Local observational diagnostics |

For scan and policy: 0 completed without findings meeting threshold; 1 completed with policy violation; 2 invalid input/arguments; 3 incomplete/provider/IO failure; 4 cancellation/deadline. Default threshold high; info, low, medium, high and critical are accepted. Detailed check-findings returns 0 for evaluated output even with findings, 3 for incomplete, 2 for invalid input, 4 for cancellation/deadline. Other commands have their own contracts. Always inspect typed JSON and coverage; scan_performed=false in candidate diagnostic/export wires does not mean a successful full generic scan. Do not discard stderr or treat every nonzero exit as a vulnerability.

## 5. Scope, resource bounds and privacy

Seven bounded candidate rules: weak RNG in key context, hardcoded keys, fixed/reused AEAD nonce, fast password hash, low PBKDF2 work factor, disabled TLS verification. Static PHP/Python analysis only, not dynamic execution or complete data-flow coverage. Unsupported syntax, unresolved analysis and limits are explicit. No source execution. File limits up to 2 MiB each, 100 MiB total, 10,000 files, 120-second worker deadline, 512 MiB worker virtual address space, bounded output 1 MiB and browser preview 1 MiB. Actual target measurements are in [C28 evidence](../evidence/C28.json); not a universal performance guarantee. No multi-user remote scan API. Direct loopback only.

Source content stays on the machine during analysis. Reports can reveal relative names, finding metadata, source digests and security weaknesses: treat them as sensitive. Avoid putting real source, keys, baseline MAC keys, report contents or private paths into public issues, CI artifacts or untrusted external tools. Viewer does not upload reports or persist browser state; dependency downloads during installation are distinct from analysis. Local filesystem and same-UID trust assumptions apply. See [deployment](../../infra/deployment.md) and [security](../../SECURITY.md).

## 6. Store, restore and upgrade

Choose an owner-private directory, use unique operation/object IDs and retain accepted bytes and trusted hashes separately. CLI storage validates and hashes reports before atomic publication; repeating an identical operation is idempotent. Conflicts, corruption, permission failure and disk exhaustion fail closed. Never delete or manually edit the manifest/blob files to repair an error. Stop writers, retain the entire original store, verify a known-good export against its separately preserved hash, import into a new empty private store as demonstrated, read back and compare. Do not restore an older backup over newer accepted authority. An exported single report is not a full store snapshot. Baseline inputs contain a secret key; retain separately with mode 0600, re-evaluate locally and do not rely on imported historical suppression. Follow [C20 evidence](../evidence/C20.json) for scope. Keep accepted installations and data separate; use [C35 signed candidate installation and recovery](SIGNED_CANDIDATE.md) for the verified local candidate scope, not a published production release. No automatic deletion, update or rollback of data.

## 7. Troubleshooting

| Observation | Action |
| --- | --- |
| Setup incomplete / unsupported Node or missing Rustup | Verify Node 24.19.0, npm 11.9.0 and Rust 1.99.1; rerun setup; do not bypass marker |
| EADDRINUSE | Use --port 0 and printed loopback URL |
| Engine unavailable | Stop supervisor, run npm run doctor, repair trusted installation, restart |
| Provider unavailable | Check bundled grammars and /usr/bin/sha256sum, permissions, trusted host; do not substitute fake provider |
| Invalid contract or unsupported schema | Use original valid v1 JSON; never strip fields to force admission |
| Partial or failed coverage | Inspect diagnostics and limits; do not report clean |
| Invalid/symlinked source path | Choose a trusted root and regular source files; do not bypass confinement |
| ENOSPC or corrupt store | Preserve originals; free unrelated space safely; verify export and restore into fresh store |
| Browser blank/unavailable | Check actual loopback server and prepared web assets; no proxy; see doctor |
| Package checksum mismatch | Reject artifact and retrieve expected bytes/hash from trusted producer |

For ordinary non-sensitive issues see [SUPPORT.md](../../SUPPORT.md); report potential vulnerabilities privately according to [SECURITY.md](../../SECURITY.md).

For data locations, retention, deletion limits and recovery procedures see [local service and privacy policy](SERVICE_POLICY.md); for supported profiles and best-effort dependency maintenance see [maintenance](MAINTENANCE.md).
