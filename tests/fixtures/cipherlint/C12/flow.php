<?php
$key = 'synthetic-secret-do-not-export';
$alias = $key;
$nonce = random_bytes(12);
$iv = $nonce;
$algo = 'aes-256-cbc';
$c = openssl_encrypt($data, $algo, $alias, 0, $iv);
