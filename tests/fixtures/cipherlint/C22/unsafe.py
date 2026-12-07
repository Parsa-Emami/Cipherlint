import hashlib
import requests
password_hash = hashlib.sha256(password).hexdigest()
requests.get(url, verify=False)
requests.get(other_url, verify=False)
