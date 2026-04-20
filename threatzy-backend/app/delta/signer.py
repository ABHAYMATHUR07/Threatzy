"""
RSA-2048 Signing Module.

Handles:
  - Keypair generation and PEM persistence
  - SHA-256 + PKCS#1 v1.5 signing
  - Signature verification (used in tests & optionally by client)
  - Public key export for the API
"""
import logging
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════
# Key Management
# ═══════════════════════════════════════════════════════════

def generate_keypair(keys_dir: str) -> tuple[str, str]:
    """
    Generate an RSA-2048 keypair and save both keys as PEM files.

    Args:
        keys_dir: Directory to store private_key.pem and public_key.pem.

    Returns:
        Tuple of (private_key_path, public_key_path).
    """
    os.makedirs(keys_dir, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # ── Serialize private key ─────────────────────────────
    priv_path = os.path.join(keys_dir, "private_key.pem")
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(priv_path, "wb") as f:
        f.write(priv_pem)

    # ── Serialize public key ──────────────────────────────
    pub_path = os.path.join(keys_dir, "public_key.pem")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(pub_path, "wb") as f:
        f.write(pub_pem)

    logger.info("RSA-2048 keypair generated in %s", keys_dir)
    return priv_path, pub_path


def load_private_key(path: str) -> PrivateKeyTypes:
    """Load an RSA private key from a PEM file."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str) -> PublicKeyTypes:
    """Load an RSA public key from a PEM file."""
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_public_key_pem(path: str) -> str:
    """Load the public key PEM as a UTF-8 string (for API responses)."""
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def ensure_keys_exist(keys_dir: str) -> None:
    """Generate the keypair if it doesn't already exist."""
    priv_path = os.path.join(keys_dir, "private_key.pem")
    pub_path = os.path.join(keys_dir, "public_key.pem")
    if not os.path.exists(priv_path) or not os.path.exists(pub_path):
        generate_keypair(keys_dir)


# ═══════════════════════════════════════════════════════════
# Signing & Verification
# ═══════════════════════════════════════════════════════════

def sign(data: bytes, private_key_path: str) -> bytes:
    """
    Sign data using SHA-256 + PKCS#1 v1.5.

    Args:
        data: Raw bytes to sign (typically the content of a .gz file).
        private_key_path: Path to the RSA private key PEM.

    Returns:
        Signature bytes.
    """
    private_key = load_private_key(private_key_path)
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return signature


def verify(data: bytes, signature: bytes, public_key_path: str) -> bool:
    """
    Verify a signature using SHA-256 + PKCS#1 v1.5.

    Args:
        data: The original signed data.
        signature: The signature to verify.
        public_key_path: Path to the RSA public key PEM.

    Returns:
        True if valid, False otherwise.
    """
    public_key = load_public_key(public_key_path)
    try:
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def sign_file(file_path: str, private_key_path: str, sig_dir: str) -> str:
    """
    Sign a file and write the signature to <sig_dir>/<basename>.sig.

    Returns the path to the .sig file.
    """
    os.makedirs(sig_dir, exist_ok=True)

    with open(file_path, "rb") as f:
        data = f.read()

    signature = sign(data, private_key_path)

    sig_filename = os.path.basename(file_path) + ".sig"
    sig_path = os.path.join(sig_dir, sig_filename)

    with open(sig_path, "wb") as f:
        f.write(signature)

    logger.info("Signed %s → %s", file_path, sig_path)
    return sig_path
