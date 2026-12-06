<?php
$key = random_bytes(32);
$nonce = random_bytes(12);
$a = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $nonce, $tag);
$nonce = random_bytes(12);
$b = openssl_encrypt($other, 'aes-256-gcm', $key, 0, $nonce, $tag);
