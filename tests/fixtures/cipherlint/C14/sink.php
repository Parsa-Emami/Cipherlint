<?php
$key = rand(1, 255);
$alias = $key;
openssl_encrypt($data, 'aes-256-cbc', $alias, 0, $iv);
