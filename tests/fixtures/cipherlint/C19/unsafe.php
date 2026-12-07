<?php
$key = 'synthetic-c18-secret';
openssl_encrypt($data,'aes-256-gcm',$key,0,'synthetic-c18-nonce',$tag);
curl_setopt($ch,CURLOPT_SSL_VERIFYPEER,false);
