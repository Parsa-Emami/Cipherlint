# C27 negative UAT matrix (acceptance pending CI)

| ID | Enabled surface | Actual verification |
|---|---|---|
| SEC-01 | Direct loopback HTTP | security.test.mjs: real server, invalid authority/port, forwarded headers, origin/site, methods, unsupported APIs, traversal and external symlink |
| SEC-02 | Engine TCP health | actual runtime token absent/wrong/oversized, unsupported verb, process replacement token, positive probe |
| SEC-03 | Private report store | portable.rs: actual Store put/get with expired, replayed, foreign, wrong object and permission grants; accepted manifest unchanged |
| SEC-04 | CLI storage | missing manifest no initialization, unrelated object, replay conflict, symlink; real foreign UID and isolated OS digest provider failure |
| SEC-05 | Analysis and offline rule providers | actual source marker, invalid paths/digest, symlink; prior C08-C25 parser, rule compiler, budget and baseline regressions |
| SEC-06 | Local browser | actual engine report, forged stable IDs, markup, prototype keys, duplicate JSON, over-limit, previous preview and no upload/storage; actual HTTP denial |
| SEC-07 | Baseline and export | mandatory C20 expiry/changed-key/code/rule, C19 validated SARIF, C22 local export and stale import tests retained |
| SEC-08 | Native/CI distribution | mandatory C23 pinned binary and C26 separate clean install, checksum/tamper, lock, SIGKILL, lost ACK, ENOSPC, no source execution |
| SEC-09 | Unsupported profile | no remote scanning, multi-tenant identity, proxy authority, arbitrary plugin/provider or signed public release claim |

No actual customer data or external target. C27 requires current source runtime and all seven workflows; no passing claim in this matrix. See threat model for trust assumptions.
