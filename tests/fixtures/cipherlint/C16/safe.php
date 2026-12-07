<?php
$file_checksum = hash('sha256', $file_bytes);
$password_hash = password_hash($password, PASSWORD_DEFAULT);
