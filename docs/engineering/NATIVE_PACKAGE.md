# C26 native candidate package

Linux x86_64 GNU/glibc (CI Ubuntu 24.04); Python 3.12 standard library for installation, /proc and /usr/bin/sha256sum at runtime. No Rust, Node, npm, Git checkout or network is needed by the installed CLI. This is a candidate-analysis CLI, not the full scanner or signed/public release. Engine 0.1.0 is the existing Cargo version, not OSS v1.

From a clean trusted checkout with pinned Rust, Node and cached crates (cargo fetch --locked), build into a fresh path under an existing operator-owned parent outside the checkout:

    sh scripts/package-native.sh --output /absolute/path/cipherlint-candidate

Build uses a fresh temporary target directory, locked offline release build, resource/lock checks and source commit/tree/identity. ZIP members are fixed, stored, sorted and timestamp-normalized; cross-build byte reproducibility remains C31. The five rule source files are for inspection: runtime uses compiled-in rules. The example config pins the actual engine bundle digest. Inventory covers every locked native registry crate including build dependencies; full redistribution notices/SBOM remain C31.

Use the trusted installer and expected archive SHA-256 from a trusted separate channel (CI producer output in acceptance). A checksum bundled with an untrusted archive is not authenticity. Signed release and upgrade recovery remain C35.

    mkdir -m 700 /absolute/path/private-prefix
    /usr/bin/python3 -I -B install-native.py install --archive /absolute/path/cipherlint-0.1.0-x86_64-unknown-linux-gnu.zip --sha256 EXPECTED_SHA256 --prefix /absolute/path/private-prefix

Use returned install_dir/bin/cipherlint. Installer rejects symlinked prefixes, duplicate/traversal/link archive members, bad checksums and mismatched engine version/rules. It stages only fixed regular files in the private prefix, verifies every byte, fsyncs and atomically publishes one content-addressed directory. Use a dedicated private prefix; the installer reserves .cipherlint-stage and .cipherlint-install.lock. Recovery rejects unknown staging contents and links without deleting them. A lock prevents concurrent writers. Retry after interruption or lost acknowledgement verifies and reuses identical bytes. No automatic upgrade pointer or deletion of previous versions/reports. Failure after rename but before parent sync is uncertain until replay verifies and syncs. Same-account hostile manipulation is outside the trust boundary; do not install as root.

Create a separate work directory with src/unsafe.py from examples/unsafe.py, then:

    /path/to/install_dir/bin/cipherlint --version
    /path/to/install_dir/bin/cipherlint findings-digest
    /path/to/install_dir/bin/cipherlint check-findings --config - --root /absolute/workdir < /path/to/install_dir/examples/config.json > report.json

Import report.json in the existing local viewer. It is the C18 stable-findings contract; scan_performed remains false. Zero candidate findings are not a security guarantee; full scan command remains unavailable until C30.
