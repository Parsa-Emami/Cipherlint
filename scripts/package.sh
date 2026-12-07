#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
exec /usr/bin/python3 -I -B "$(dirname "$0")/package-full.py" "$@"
