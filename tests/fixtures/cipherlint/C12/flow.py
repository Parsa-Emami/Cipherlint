import secrets
key = b'synthetic-secret-do-not-export'
alias = key
nonce = secrets.token_bytes(12)
iv = nonce
mode = 1
cipher = AES.new(alias, mode, nonce=iv)
