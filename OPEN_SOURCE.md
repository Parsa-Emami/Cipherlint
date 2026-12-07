# CipherLint: open-source contract

Project source is public under [Apache-2.0](LICENSE). The supported local core includes the Rust CLI, React report viewer, rules, synthetic examples, tests, build recipes and resource/provider instructions without paid/cloud accounts, proprietary entitlements or sibling repositories. package.json private=true only prevents accidental npm publication.

C30 establishes the local reference workflow; C31 establishes reproducible full-candidate packaging on the tested profile. This is not a signed published v1. C35/C39/C40 remain mandatory. See [user guide](docs/release/USER_GUIDE.md), [artifact guide](docs/release/ARTIFACTS.md), [evidence](docs/evidence/C31.json), [deployment](infra/deployment.md).

Upstream dependencies retain their licenses. Lock and inventory every library/provider/grammar/rule/dataset; C31 collects upstream license texts and a conservative CycloneDX inventory. [Third-party notices](THIRD_PARTY_NOTICES.md) is an index, not independent legal certification. Optional build/platform entries are not all redistributed; host Node/glibc/coreutils prerequisites remain external. Unknown/restricted required resources block release. Do not commit private source, secrets, incident data or license-unknown fixtures. [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md).
