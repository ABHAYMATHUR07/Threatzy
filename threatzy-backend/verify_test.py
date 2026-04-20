import os
import json
import base64
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

def verify_signature(data_bytes, sig_b64, pub_pem_str):
    pub_key = serialization.load_pem_public_key(pub_pem_str.encode('utf-8'))
    sig_bytes = base64.b64decode(sig_b64)
    try:
        pub_key.verify(
            sig_bytes,
            data_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception as e:
        print(f"Verification failed: {e}")
        return False

DATA_DIR = r"r:\Final year project\Android app\show_backup\Threatzy_V1\threatzy-backend\data"
KEYS_DIR = r"r:\Final year project\Android app\show_backup\Threatzy_V1\threatzy-backend\keys"

def check_keypair(priv_pem_path, pub_pem_str):
    priv_key = serialization.load_pem_private_key(open(priv_pem_path, "rb").read(), None)
    pub_key = serialization.load_pem_public_key(pub_pem_str.encode("utf-8"))
    msg = b"hello"
    sig = priv_key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    try:
        pub_key.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
        print("Keypair matches!")
    except Exception:
        print("KEYPAIR DOES NOT MATCH!")

with open(os.path.join(KEYS_DIR, "public_key.pem"), "r") as f:
    pub_pem = f.read()

check_keypair(os.path.join(KEYS_DIR, "private_key.pem"), pub_pem)

# 2. Read the latest delta status
with open(os.path.join(DATA_DIR, "delta_status.json"), "r") as f:
    delta_status = json.load(f)

add_sig_file = delta_status['files']['delta_add_sig']
print(f"Signature file: {add_sig_file}")
print(f"Sig file mtime: {os.path.getmtime(add_sig_file)}")

# 3. Read the actual sig base64
with open(add_sig_file, "rb") as f:
    actual_sig_b64 = base64.b64encode(f.read()).decode('ascii')

# 4. Read the target file
file_to_check = delta_status['files']['delta_add']
print(f"Checking file: {file_to_check}")
print(f"GZ file mtime: {os.path.getmtime(file_to_check)}")

with open(file_to_check, "rb") as f:
    data_bytes = f.read()

print(f"File size: {len(data_bytes)} bytes")

# 5. Verify
result = verify_signature(data_bytes, actual_sig_b64, pub_pem)
print("VERIFICATION RESULT:", "SUCCESS" if result else "FAILED")
