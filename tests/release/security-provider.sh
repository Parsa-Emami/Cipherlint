#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run on the dedicated ephemeral Linux CI runner. Bind mounts affect only
# the child mount namespace; never alter installed system binaries.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
exe="$root/cipherlint"
cp target/debug/cipherlint "$exe"
chmod 755 "$exe"
uid=$(id -u)
gid=$(id -g)
"$exe" storage put "$root/store" op accepted < tests/fixtures/cipherlint/C05/report.json > "$root/receipt"
cp "$root/store/manifest.json" "$root/before"
if sudo -n -u nobody "$exe" storage get "$root/store" accepted > "$root/foreign.out" 2> "$root/foreign.err"; then exit 1; fi
test ! -s "$root/foreign.out"
grep -q unauthorized "$root/foreign.err"
# Trusted OS provider unavailable: real child executes with original UID.
if sudo -n unshare --mount --propagation private /bin/sh -c 'mount --bind /usr/bin/false /usr/bin/sha256sum; exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups "$3" storage put "$4" next next' sh "$uid" "$gid" "$exe" "$root/store" < tests/fixtures/cipherlint/C05/report.json > "$root/provider.out" 2> "$root/provider.err"; then exit 1; fi
test ! -s "$root/provider.out"
grep -q provider_unavailable "$root/provider.err"
node_path=$(command -v node)
sudo -n unshare --mount --propagation private /bin/sh -c 'mount --bind /usr/bin/false /usr/bin/sha256sum; exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups /usr/bin/env HOME="$5" "$3" tests/release/readiness-provider.mjs "$4"' sh "$uid" "$gid" "$node_path" "$root/store" "$HOME"
cmp "$root/before" "$root/store/manifest.json"
"$exe" storage get "$root/store" accepted > "$root/after"
cmp tests/fixtures/cipherlint/C05/report.json "$root/after"
echo C27_REAL_UID_PROVIDER_BOUNDARY_PASS
