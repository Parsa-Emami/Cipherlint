# C36 independent onboarding results

Status: verified technical acceptance on the historical tested candidate; final evidence commit CI and merge required. C35 is verified and merged.

## Exact source and environment

- Tested merge commit: `7f6713cf4078747c939dcb8e613082ed2aa406a2`.
- Git tree: `09c6ad928818fc9602226a35f631832a4cb3e1d9`.
- Source identity: `sha256:ebea9ee9be06c4cf1293ebd7a49c0dae64f24a49dbc53c143f13915d1a1ff529`.
- Dedicated fresh Ubuntu 24.04 hosted Linux runner, 4 vCPU, 16760320000 bytes memory. Kernel: 7.0.0-1020-azure.
- Node v24.19.0; npm 11.9.0; rustc 1.99.1 (58cf8f9c3 2026-10-13); cargo 1.99.1 (5f94df478 2026-08-27).
- Independent run: [47799599943](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799599943); ordinary regression [47799600277](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799600277).

The dedicated job provisions pinned host tools, then uses empty npm/Cargo application caches, an unbuilt checkout and a real transport clone of the exact Git tree. The public setup, doctor, start and exact user-guide block run against the actual engine, followed by the typed local browser workflow. A separate environment satisfies the C36 environment option; it is not an independent human contributor.

## Observed effort

| Stage | Elapsed ms |
| --- | ---: |
| clone_ms | 77 |
| setup_ms | 16281 |
| doctor_ms | 108 |
| browser_prerequisites_ms | 17807 |
| guide_ms | 175 |
| startup_ms | 168 |
| browser_ms | 4005 |
| provider_negative_ms | 847 |
| total_ms | 39815 |

The total excludes initial host prerequisite provisioning. Guide time covers the entire documented multi-scan/recovery block, not isolated first-scan latency. The warm clone regression measured 16705 ms with npm 11.17.0; it is not the cold pinned acceptance. No timing SLA.

## Actual scanner and browser acceptance

| Fixture | Exit | Status | Findings |
| --- | ---: | --- | ---: |
| PY-UNSAFE-RNG | 1 | complete | 1 |
| PY-SAFE-RNG | 0 | complete | 0 |
| PHP-UNSAFE-RNG | 1 | complete | 1 |
| PHP-SAFE-RNG | 0 | complete | 0 |
| PY-INVALID-SYNTAX | 3 | failed | 0 |

The observed report digest after restart/restore was `cbc3d1ccf28c160a05de73d59ae3f53d46f4a86ca29bcb5633c5aaca3e988717`. SARIF, stable finding identity, baseline revalidation, rejected corrupt restore, no source execution and no browser upload passed. The exact public guide also exercised cancellation exit 4 and recovered report bytes.

## Observed expected failures

| Case | Exit | Outcome |
| --- | ---: | --- |
| missing_rustup | 1 | Setup failed at rustup run 1.99.1 cargo build |
| actual_hash_provider_unavailable | 3 | provider_unavailable |
| malformed_source | 3 | syntax_error |
| malformed_config | 2 | C30 browser assertions |
| missing_scan_root | 3 | C30 browser assertions |

Missing Rustup left no setup completion marker. Actual hash provider unavailability produced non-ready browser state and preserved accepted data. No unexpected failure in the completed independent run. The corrected cache isolation and full-line startup parsing are retained.

## Regression and limits

All nine workflows passed, including 33 Chromium regressions, actual runtime and signed C35 upgrade/rollback with crash and disk-full recovery. See [C36 evidence](../evidence/C36.json). No independent human/user study, demand/pilot count, external public-release installation, arbitrary host support, security certification or release publication is claimed. The local transport clone is not a public anonymous network clone; the tested environment is a fresh independent job. Production signer enrollment remains later release work.
