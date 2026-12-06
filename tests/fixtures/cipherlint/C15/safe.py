from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
key = secrets.token_bytes(32)
nonce = secrets.token_bytes(12)
cipher = AESGCM(key)
a = cipher.encrypt(nonce, data, None)
nonce = secrets.token_bytes(12)
b = cipher.encrypt(nonce, other, None)
