<!-- SPDX-License-Identifier: Apache-2.0 -->
# C19 handoff — acceptance pending

C18 is verified and merged. C19 adds a separate output crate, compatible JSON and SARIF CLI, local browser downloads, official pinned developer/CI schema validation and regression tests. The official schema is fetched only in developer CI; no runtime upload or schema download. Review checkpoints C20/C25/C30/C35/C40 are machine-enforced in both plan validators. Check exact-head CI, record actual C19 evidence and then advance to C20. At C20 audit the entire active C01–C20 implementation, remediate findings, and record the enhanced mandatory review; do not mark code reviews completed in advance. No protected paths changed. No GitHub live SARIF upload or full scanner readiness claim.
