#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
exec /usr/bin/python3 -I -B scripts/native-package.py build "$@"
