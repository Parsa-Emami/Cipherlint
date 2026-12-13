#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run on a fresh supported runner; no signer secret or publishing permission.
set -eu
umask 077
assets=$1 commit=$2 digest=$3 fingerprint=$4
archive=cipherlint-0.1.0-linux-x86_64-full.zip
base=$(mktemp -d)
trap 'rm -rf "$base"' EXIT
(cd "$assets" && sha256sum --strict -c ASSET-SHA256SUMS.txt)
node scripts/c40-gate.mjs bundle "$commit" "$digest" "$assets/CI-RUNS.json" "$assets" "$fingerprint" | cmp - "$assets/RELEASE_MANIFEST.json"
python3 -I -B scripts/install-release.py init --root "$base/authority" --fingerprint "$fingerprint"
python3 -I -B scripts/install-release.py install --root "$base/authority" --archive "$assets/$archive" --evidence "$assets/evidence.json" --signature "$assets/signature" --key "$assets/public.pem" > "$base/install.json"
cat "$base/install.json"
payload=$(jq -er '.payload' "$base/install.json")
python3 -I -B scripts/install-release.py status --root "$base/authority"
python3 -I -B tests/release/c40-installed.py "$payload" "$base/report.json"
# Browser dependency preparation is a test prerequisite, never an installation
# prerequisite; the packaged runtime must not download, rebuild or upload source.
npm pack npm@11.9.0 --pack-destination "$base"
node --input-type=module -e 'import fs from "node:fs";import crypto from "node:crypto";const l=JSON.parse(fs.readFileSync("docs/engineering/toolchain-lock.json"));const a=fs.readFileSync(process.argv[1]);if("sha512-"+crypto.createHash("sha512").update(a).digest("base64")!==l.npm.integrity)process.exit(1)' "$base/npm-11.9.0.tgz"
npm install --prefix "$base/npm" --ignore-scripts --no-audit --no-fund "$base/npm-11.9.0.tgz"
node "$base/npm/node_modules/npm/bin/npm-cli.js" ci --ignore-scripts --no-audit --no-fund
node "$base/npm/node_modules/npm/bin/npm-cli.js" exec -- playwright install --with-deps chromium
node tests/release/full-package-browser.mjs "$payload" "$base/report.json"
