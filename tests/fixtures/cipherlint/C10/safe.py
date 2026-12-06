# SPDX-License-Identifier: Apache-2.0
# Synthetic static-analysis fixture; never execute.
import secrets

def key_bytes():
    return secrets.token_bytes(32)
