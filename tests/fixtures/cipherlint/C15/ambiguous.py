from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = unknown
cipher = AESGCM(key)
cipher.encrypt(unknown_nonce, data, None)
