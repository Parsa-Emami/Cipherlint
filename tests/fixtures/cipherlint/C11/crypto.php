<?php
$key = 'synthetic-secret-do-not-export';
$iv = random_bytes(16);
$c = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, false);
