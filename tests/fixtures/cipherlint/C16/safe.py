import hashlib
file_checksum = hashlib.sha256(file_bytes).hexdigest()
password_hash = hashlib.pbkdf2_hmac('sha256', password, salt, 600000)
