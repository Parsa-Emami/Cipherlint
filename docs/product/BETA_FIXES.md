# C37 acceptance blocker closure

Status: C37 contractual technical acceptance verified against the historical tested candidate; C36 is merged. Final CI and merge are pending.

## Observed failures and dispositions

| ID | Actual observation | Fix / regression |
| --- | --- | --- |
| C37-01 | C36 warm clone run [47799600277](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799600277) reported npm 11.17.0 rather than documented 11.9.0; independent run [47799599943](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47799599943) used the correct pin | Verify npm archive against existing locked SHA-512, put pinned npm first in web CI PATH, require version 11.9.0 in both acceptance modes; actual pinned cold and warm clone markers passed |
| C37-02 | C35 full-package run [47792984598](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47792984598) failed unsafe_output_path for intermediate 0755 directories; corrected run [47793746274](https://github.com/Parsa-Emami/Cipherlint/actions/runs/47793746274) passed | Preserve private component mkdir, exact file/dir inventory and exclusive writer lock; repeat actual signed upgrade/rollback, SIGKILL and ENOSPC. Do not weaken checks |
| C37-03 | C36 pre-acceptance correction separated npm launcher cache and parsed complete startup lines; no observed failed CI for this issue claimed | Preserve cold cache assertions; extract bounded startup framing, require loopback and real runtime readiness, reject malformed/oversized/partial/early-exit records; add actual fragmented child test and repeat real clone/start |
| C37-04 | C30/C33 evidence confirms deliberate malformed input/provider outage and corrupt restore rejection, not unresolved defects | Repeat actual typed errors, local viewer, no source execution, no browser upload, deterministic IDs, restart and byte-preserving restore; preserve previous browser result on bad import |

Documentation clarifies actual invalid syntax wire status and links signed candidate recovery. No new human beta reports or user feedback were received or invented. No new dependencies or protected path changes. The affected regressions passed on the source-bound candidate. Existing limitations remain: supported Linux local profile, no arbitrary engine-format rollback, production signing identity and public release later.

## Observed retest closure

Tested merge 9b680130cf0b7abc31100f428735952577598af0, tree d5ce6962a5da55507a8347a08c39b6b13c7c95bd, source sha256:9be2d488f4f4deb919682fe57afd7e53aa44b55af2b4b4d7418791f1d669e097. Both actual clone paths report npm 11.9.0 and the same fixture hashes. Independent full harness 44007 ms after host provisioning. Actual fragmented child, malformed record, wrong host/readiness, output limit, premature exit and deadline passed in 46/46 web unit tests; 33/33 browser tests. Actual missing Rustup, provider outage, five scanner fixtures, stable IDs, SARIF, restart and restore passed. Full package repeats actual signed rollback, SIGKILL, ENOSPC and private directories; newer report retained. 8/9 workflows succeeded at evidence capture; native-package clean-install remained queued, not claimed successful. The closing commit must pass all nine against main before merge. No independent human feedback or publication claim. See [C37 evidence](../evidence/C37.json).
