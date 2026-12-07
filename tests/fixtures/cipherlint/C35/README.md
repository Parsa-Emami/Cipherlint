# C35 independent cryptographic preflight fixtures

SPDX-License-Identifier: Apache-2.0

Repository-owned synthetic bytes and expected outcomes. Real ephemeral Ed25519 keys are generated in the test process; no production key, source execution, or external data. These fixtures exercise signature, pinned SPKI fingerprint, expiry, revision floor and byte integrity only. They do not establish full ZIP validation, durable monotonic state, installation, rollback, actual scan report retention or independent review.
