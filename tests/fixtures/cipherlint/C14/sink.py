from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import random
key = random.randbytes(32)
alias = key
AESGCM(alias)
