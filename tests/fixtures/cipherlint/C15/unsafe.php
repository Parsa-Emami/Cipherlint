<?php
$key = 'synthetic-secret-key';
$nonce = 'synthetic-fixed-nonce';
$a = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $nonce, $tag);
$b = openssl_encrypt($other, 'aes-256-gcm', $key, 0, $nonce, $tag);
