<?php
// SPDX-License-Identifier: Apache-2.0
// Synthetic static-analysis fixture; never execute.
function key_bytes(): string {
    $key = '';
    for ($i = 0; $i < 32; $i++) {
        $key .= chr(mt_rand(0, 255));
    }
    return $key;
}
