import secrets
import requests
key = b'synthetic-secret-do-not-export'
nonce = secrets.token_bytes(12)
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
requests.get(url, verify=False)
