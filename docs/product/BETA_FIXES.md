# C37 acceptance blocker closure

Status: implementation candidate; final acceptance pending actual CI and merged C36.

## Observed failures and dispositions

| ID | Actual observation | Fix / regression |
| --- | --- | --- |
| C37-01 | C36 warm clone run [47799600277](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799600277) reported npm 11.17.0 rather than documented 11.9.0; independent run [47799599943](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799599943) used the correct pin | Verify npm archive against existing locked SHA-512, put pinned npm first in web CI PATH, require version 11.9.0 in both acceptance modes; actual clone marker and negative regressions pending |
| C37-02 | C35 full-package run [47792984598](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47792984598) failed unsafe_output_path for intermediate 0755 directories; corrected run [47793746274](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47793746274) passed | Preserve private component mkdir, exact file/dir inventory and exclusive writer lock; repeat actual signed upgrade/rollback, SIGKILL and ENOSPC. Do not weaken checks |
| C37-03 | C36 pre-acceptance correction separated npm launcher cache and parsed complete startup lines; no observed failed CI for this issue claimed | Preserve cold cache assertions; extract bounded startup framing, require loopback and real runtime readiness, reject malformed/oversized/partial/early-exit records; add actual fragmented child test and repeat real clone/start |
| C37-04 | C30/C33 evidence confirms deliberate malformed input/provider outage and corrupt restore rejection, not unresolved defects | Repeat actual typed errors, local viewer, no source execution, no browser upload, deterministic IDs, restart and byte-preserving restore; preserve previous browser result on bad import |

Documentation clarifies actual invalid syntax wire status and links signed candidate recovery. No new human beta reports or user feedback were received or invented. No new dependencies or protected path changes. No actual C37 acceptance until all affected regressions run. Existing limitations remain: supported Linux local profile, no arbitrary engine-format rollback, production signing identity and public release later.
