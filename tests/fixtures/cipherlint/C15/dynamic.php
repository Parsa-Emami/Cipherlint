<?php
$key = random_bytes(32);
$nonce = random_bytes(12);
openssl_encrypt($data, $mode, $key, 0, $nonce, $tag);
