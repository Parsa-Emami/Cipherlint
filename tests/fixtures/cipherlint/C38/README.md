# C38 synthetic storage recovery fixtures

SPDX-License-Identifier: Apache-2.0. Repository-owned synthetic bytes and expected transaction boundary, quota and error outcomes; no real user data. The private Rust test invokes the actual store and kills only its own test child. Existing C05 isolated tmpfs and C30 actual scanner/browser tests remain mandatory; no mock-only durability claim.
