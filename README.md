# CipherLint

[![Source](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/contracts.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/contracts.yml?query=branch%3Amain) [![Plan](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/plan.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/plan.yml?query=branch%3Amain) [![Web](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/web.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Cipherlint/actions/workflows/web.yml?query=branch%3Amain)

[CI source integrity and dependency updates](docs/engineering/CI_SOURCE_INTEGRITY.md)


Open-source local-first web application under [Apache-2.0](LICENSE). **Current implementation: local Rust runtime foundation; complete scanner workflow pending.**

## Clone and run the current workspace

Prerequisites: Linux x86_64, Git, Node 24.19+ within Node 24, Rustup with Rust/Cargo 1.99.1, and C compiler/linker.

```sh
git clone https://github.com/Parsa-Emami/Cipherlint.git
cd Cipherlint
npm run setup
npm start
```

Open http://127.0.0.1:4173. Current features are a roadmap browser and local bounded JSON structure preview. The supervised Rust runtime reports real grammar/health readiness; scanning and security results remain unavailable. No database, paid/cloud account, domain or sibling clone is required. [Clone guide](docs/engineering/CLONE_TO_RUN.md).

## Native candidate packaging

See [C26 native package build and install](docs/engineering/NATIVE_PACKAGE.md) for the Linux x86_64 candidate CLI, checksum verification and offline rule bundle. This is not a published or signed release; full scanner acceptance remains C30.

## Full product endpoint

Install CLI -> scan positive/negative crypto fixtures -> check stable IDs -> produce SARIF -> load report locally in viewer -> confirm no source network transmission.

[C30](plans/commits/C30.md) proves the first locally usable supported product from a clean clone, including restart/restore. [C40](plans/commits/C40.md) proves complete published OSS v1. These are future evidence gates, not current shell capability claims. [Runtime resources](ops/runtime-requirements.json).

## Implement the next commit

```sh
npm run plan -- status
npm run plan -- next
npm run plan -- show C07
npm run check
```

Each [work card](plans/COMMIT_ROADMAP.md) specifies paths, actions, resources, fixtures, acceptance, negative tests, command availability and rollback. [AGENTS.md](AGENTS.md) and [execution contract](docs/agents/EXECUTION_CONTRACT.md) let an agent resume from this repository alone. [فارسی](docs/ROADMAP_FA.md).

[Open-source contract](OPEN_SOURCE.md) · [Contributing](CONTRIBUTING.md) · [Third-party inventory](THIRD_PARTY_NOTICES.md) · [Definition of done](docs/release/DEFINITION_OF_DONE.md) · [Security](SECURITY.md). No DB schema, migration, .env or Dockerfile changes are authorized.
