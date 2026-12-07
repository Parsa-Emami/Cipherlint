from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
key = b'synthetic-secret-key'
nonce = secrets.token_bytes(12)
cipher = AESGCM(key)
a = cipher.encrypt(nonce, data, None)
b = cipher.encrypt(nonce, other, None)
