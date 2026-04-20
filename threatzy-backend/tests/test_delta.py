"""
Tests for the Delta Generation & Crypto modules.
"""
import gzip
import json
import os
import tempfile

import pytest

from app.delta.signer import (
    generate_keypair,
    sign,
    verify,
    sign_file,
    load_public_key_pem,
)


# ═══════════════════════════════════════════════════════════
# RSA Signer Tests
# ═══════════════════════════════════════════════════════════
class TestRSASigner:
    def setup_method(self):
        self.tmpdir = tempfile.mkdtemp()
        self.keys_dir = os.path.join(self.tmpdir, "keys")
        self.priv_path, self.pub_path = generate_keypair(self.keys_dir)

    def test_keys_generated(self):
        assert os.path.exists(self.priv_path)
        assert os.path.exists(self.pub_path)

    def test_public_key_pem_format(self):
        pem = load_public_key_pem(self.pub_path)
        assert pem.startswith("-----BEGIN PUBLIC KEY-----")
        assert pem.strip().endswith("-----END PUBLIC KEY-----")

    def test_sign_verify_roundtrip(self):
        data = b"Hello, Threatzy!"
        signature = sign(data, self.priv_path)
        assert verify(data, signature, self.pub_path) is True

    def test_tampered_data_fails_verification(self):
        data = b"Original data"
        signature = sign(data, self.priv_path)
        tampered = b"Tampered data"
        assert verify(tampered, signature, self.pub_path) is False

    def test_sign_file_creates_sig(self):
        # Create a test file
        test_file = os.path.join(self.tmpdir, "test.gz")
        with open(test_file, "wb") as f:
            f.write(b"compressed content placeholder")

        sig_dir = os.path.join(self.tmpdir, "sigs")
        sig_path = sign_file(test_file, self.priv_path, sig_dir)

        assert os.path.exists(sig_path)
        assert sig_path.endswith(".sig")

        # Verify the signature
        with open(test_file, "rb") as f:
            data = f.read()
        with open(sig_path, "rb") as f:
            sig = f.read()

        assert verify(data, sig, self.pub_path) is True


# ═══════════════════════════════════════════════════════════
# Delta Generator Tests
# ═══════════════════════════════════════════════════════════
class TestDeltaFiles:
    """Test the JSONL.gz read/write helpers."""

    def test_write_and_read_jsonl_gz(self):
        from app.delta.generator import _write_jsonl_gz

        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, "test.jsonl.gz")

        records = [
            {"type": "ip", "value": "1.2.3.4", "score": 50.0},
            {"type": "domain", "value": "evil.com", "score": 90.0},
        ]
        count = _write_jsonl_gz(records, path)
        assert count == 2
        assert os.path.exists(path)

        # Read back and verify
        read_back = []
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    read_back.append(json.loads(line))

        assert len(read_back) == 2
        values = {r["value"] for r in read_back}
        assert "1.2.3.4" in values
        assert "evil.com" in values

    def test_snapshot_hash_determinism(self):
        from app.delta.generator import _compute_snapshot_hash

        iocs_a = [
            {"value": "1.2.3.4", "type": "ip"},
            {"value": "evil.com", "type": "domain"},
        ]
        iocs_b = [
            {"value": "evil.com", "type": "domain"},
            {"value": "1.2.3.4", "type": "ip"},
        ]
        # Different order should produce the same hash
        assert _compute_snapshot_hash(iocs_a) == _compute_snapshot_hash(iocs_b)
