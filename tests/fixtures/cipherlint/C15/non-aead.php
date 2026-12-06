<?php
$key = random_bytes(32);
$iv = 'synthetic-fixed-iv';
openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
