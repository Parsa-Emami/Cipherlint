<!-- SPDX-License-Identifier: Apache-2.0 -->
# C16 context analysis — acceptance pending

This implementation distinguishes explicit module-level password-hash assignment and file checksum assignment in the bounded PHP/Python AST. Direct named inputs and targets are syntactic context hints, not proof of database persistence. Selected fast hashes, password_hash and PBKDF2 are recognized. The PBKDF2 iteration floor of 1000 is intentionally narrow: it is not a recommended setting or an endorsement of larger values. No source execution or source material in findings. Dynamic algorithms, aliases, keyword bindings and broader data flow are outside this initial scope; explicit target contexts outside the supported shape are unresolved. A non-finding is not evidence of safety.

Use `cipherlint hash-kdf-digest` to obtain the fixed context rule pack digest, set `rule_pack_digest` in the normal versioned input config, and run `cipherlint check-hash-kdf --config - --root DIR`. The JSON report has kind `hash-kdf`, can be imported locally into the browser, and is checked for deterministic structural consistency. An imported digest is not independent proof of source or authenticity. The contextual policy uses its own fixed typed pack because the generic C13 compiler does not yet model password context or iterations.

C16 is not verified until complete source-bound acceptance/regression evidence is available. No completion claim is made by this document.
