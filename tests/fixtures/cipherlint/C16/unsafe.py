import hashlib
password_hash = hashlib.sha256(password).hexdigest()
stored_password_hash = hashlib.pbkdf2_hmac('sha256', password, salt, 1)
