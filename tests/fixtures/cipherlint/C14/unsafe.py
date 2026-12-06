# SPDX-License-Identifier: Apache-2.0
# Synthetic static-analysis fixture; never execute.
import random

def key_bytes():
    return bytes(random.getrandbits(8) for _ in range(32))
