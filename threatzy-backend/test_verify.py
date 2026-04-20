import requests
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

status = requests.get('http://127.0.0.1:5000/api/v1/feeds/latest').json()
delta_url = status['files']['delta_add']['url']
sig_b64 = status['files']['delta_add']['signature_b64']
pub_pem = requests.get('http://127.0.0.1:5000/api/v1/keys/public').json()['public_key']

pub_key = serialization.load_pem_public_key(pub_pem.encode('utf-8'))
data = requests.get(delta_url).content
sig = base64.b64decode(sig_b64)

try:
    pub_key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
    print("Verification SUCCESS")
except Exception as e:
    print("Verification FAILED:", e)
