<?php
$password_hash = hash('sha256', $password);
$stored_password_hash = hash_pbkdf2('sha256', $password, $salt, 1);
