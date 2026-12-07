# CipherLint: clone to run

## Runnable today

Install Linux x86_64, Git, Node 24.19.0, npm 11.9.0, Rustup with the pinned Rust 1.99.1 toolchain, a C compiler/linker, Python 3 and GNU coreutils (tested Ubuntu 24.04/glibc), then:

```sh
git clone https://github.com/Parsa-Emami/Cipherlint.git
cd Cipherlint
npm run setup
npm start
```

Open http://127.0.0.1:4173 (or run npm start -- --port 0 and open the printed URL). Setup installs the locked web dependencies, builds the pinned Rust workspace and builds the web UI; the completion marker is written only on success. No Python/PHP runtime, database, cloud account or domain is needed. C30 provides a bounded local PHP/Python CLI scanner and typed report viewer. HTTP scan admission remains disabled; use the CLI for analysis.

`npm run setup -- --check` shows preparation without changes. `--skip-install` builds using already installed dependencies. `npm run doctor` reports actual web/core state. `npm run release:check` deliberately exits 2 until full evidence is ready. Ctrl+C stops both the web server and Rust engine. An unexpected engine exit stops the supervisor with a nonzero exit; restart explicitly after diagnosis. Ports can be selected with `npm start -- --port 4301` or `npm start -- --port 0` for an OS-assigned port. Use the emitted loopback URL. See [C32 deployment boundary](../../infra/deployment.md); do not proxy or expose the runtime.

## Supported local product

The same clone/setup/start sequence prepares and supervises the actual Rust engine and local resources; C30 verifies the reference workflow. Follow the [user guide](../release/USER_GUIDE.md) for a tested first scan and report recovery. No second undocumented terminal, paid account, sibling clone or owned public domain. C03 implements local lifecycle/health and C31 supplies verified convenience artifacts plus a documented source-build alternative. Downloads may be needed to prepare resources; user payloads are not sent to a compulsory proprietary service. No global runtime install, system trust change or user data deletion occurs implicitly.

Local resources: bundled Tree-sitter grammars and offline rules. Hardware target: 2 vCPU / 2048 MiB RAM / 4096 MiB free disk plus real dataset/provider/backup space. C28 measured the constrained reference workload; see [evidence](../evidence/C28.json) for the observed scope. Full engine support initially targets Linux x86_64; other hosts require their own actual C30/C33 evidence. Rootless workloads need Linux or a tested Linux/WSL2 host.

`local-demo` uses synthetic fixtures and isolated development providers; `local-private` requires real identity/permission, provider durability, revocation and restore evidence before sensitive use. A development provider mode never becomes a production vault/gateway by relabeling it.

## Checks

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The current test:clone performs a real local Git clone of the staged/committed source, runs setup and verifies supervised runtime readiness, real health and disabled scan admission. C30 extends it to the actual tests/scenarios/clone-to-value.json workflow and real engine readiness. C34 additionally executes the exact user-guide walkthrough inside the clean clone; the C30 workflow and C33 browser regressions remain required. C36 adds `npm run test:clone -- --independent` on a dedicated fresh GitHub-hosted Ubuntu runner with empty npm/Cargo application caches and only pinned host prerequisites. It measures clone, setup, doctor, startup, exact user guide, browser and actual provider outage; it is not an independent human review or a timing SLA. Ordinary contributors should use `npm run test:clone`; the independent mode requires the isolated CI job. Optional hosting/package operations remain in WEB_RUNBOOK.md.

For offline setup, first populate the locked npm and Cargo caches using a trusted networked setup. Then use `npm run setup -- --offline` with the pinned toolchain already installed. For the complete prebuilt candidate see [C31 packaging](../release/ARTIFACTS.md). Runtime does not require a network account. No physical mobile or unsupported OS certification is implied.

C37 acceptance uses the locked npm 11.9.0 in both CI clone paths; ordinary warm regression previously observed 11.17.0. Check `npm --version` against the documented pin before comparing results. The C01 historical specification is not a wire-format report: actual invalid syntax has result status `failed`, diagnostic `syntax_error`, incomplete coverage and exit 3 in the current reference workflow. Do not treat it as a clean report.
