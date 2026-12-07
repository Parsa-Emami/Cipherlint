# C25 cumulative review working record — not yet acceptance
C24 measured source ba85bc348bd1e6debb8f712cefa23f993aa3fe40: development 14 TP/0 FP/0 FN, held-out 13 TP/0 FP/1 FN; four hardcoded-key samples incomplete. Original labels and evidence are immutable. Rerun the now-observed held-out set as regression, not new blind quality evidence.

- C25-R01 HIGH domain correctness: C17 direct-name-only TLS rule produced false-clean for requests alias and unsupported imports. Admit exact top-level alias, canonical API IDs, fail closed on rebinding/escape/unsupported imports; regression for positive, negative, and ambiguous cases. Pending actual CI.
- C25-R02 MEDIUM evidence integrity: C24 binary digest was calculated only after benchmark. Bind pre/post bytes and reject changes, while maintaining trusted immutable executable prerequisite; not adversarial same-user TOCTOU protection. Pending CI.
- C25-R03 MEDIUM coverage limitation: four hardcoded-key samples were detected but unresolved RNG provenance. Do not suppress coverage gap merely to improve metric. C30 full workflow and future corpus expansion remain.
- C25-R04 MEDIUM trust boundaries: C21 RLIMIT_AS and CPU are per-process, no cgroup aggregate or unconditional descendant cleanup after abrupt parent death; C27/C28 retain acceptance.
- C25-R05 MEDIUM CI trust: C23 pinned producer uses historical engine revision, not independent signed release provenance. Current source regression runs current binary. Consumer trust roots and immutable workflow approvals remain necessary; no live SARIF upload.
- C25-R06 MEDIUM dataset: public synthetic/self-reviewed, not representative; now-observed held-out not blind. No accuracy threshold or general field guarantee.
- C25-R07 MEDIUM dependency/release: no new registry dependencies; complete redistributed notices and independent artifact install/signing remain C31/C35/C36/C39/C40.
Review scope must include C01–C25 active layers and all eight dimensions, bound to final tested source. Do not mark passed merely because this working record exists.
