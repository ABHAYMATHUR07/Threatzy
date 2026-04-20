"""
Tests for the Flask API endpoints.
"""
import json
import os
import tempfile

import pytest

from app import create_app
from app.extensions import db


@pytest.fixture
def app():
    """Create a test Flask application."""
    app = create_app("development")

    # Use a temporary database
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_db.close()
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{tmp_db.name}"

    # Use temp dirs for keys and data
    tmp_dir = tempfile.mkdtemp()
    app.config["KEYS_DIR"] = os.path.join(tmp_dir, "keys")
    app.config["DATA_DIR"] = os.path.join(tmp_dir, "data")
    app.config["SIG_DIR"] = os.path.join(tmp_dir, "data", "signatures")
    app.config["PUBLIC_KEY_PATH"] = os.path.join(tmp_dir, "keys", "public_key.pem")
    app.config["PRIVATE_KEY_PATH"] = os.path.join(tmp_dir, "keys", "private_key.pem")

    with app.app_context():
        db.create_all()

    yield app

    # Cleanup
    os.unlink(tmp_db.name)


@pytest.fixture
def client(app):
    """Flask test client."""
    return app.test_client()


# ═══════════════════════════════════════════════════════════
# Health Check
# ═══════════════════════════════════════════════════════════

class TestHealthCheck:
    def test_health_returns_ok(self, client):
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "ok"
        assert data["service"] == "threatzy-backend"


# ═══════════════════════════════════════════════════════════
# Public Key Endpoint
# ═══════════════════════════════════════════════════════════

class TestPublicKey:
    def test_returns_pem(self, client):
        resp = client.get("/api/v1/keys/public")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["algorithm"] == "RSA-2048"
        assert data["format"] == "PEM"
        assert "BEGIN PUBLIC KEY" in data["public_key"]

    def test_idempotent(self, client):
        """Calling twice should return the same key."""
        resp1 = client.get("/api/v1/keys/public")
        resp2 = client.get("/api/v1/keys/public")
        key1 = resp1.get_json()["public_key"]
        key2 = resp2.get_json()["public_key"]
        assert key1 == key2


# ═══════════════════════════════════════════════════════════
# Feed Latest Endpoint
# ═══════════════════════════════════════════════════════════

class TestFeedLatest:
    def test_returns_pending_when_no_status_file(self, client):
        """Before the scheduler has run, the endpoint returns 'pending'."""
        resp = client.get("/api/v1/feeds/latest")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "pending"
        assert data["counts"]["added"] == 0
        assert data["counts"]["removed"] == 0
        assert data["files"] is None

    def test_returns_stored_result_after_generation(self, client, app):
        """After the scheduler writes delta_status.json, endpoint serves it."""
        import json

        status = {
            "status": "generated",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "added": 5,
            "removed": 2,
            "files": {
                "delta_add": "dummy_add_path",
                "delta_remove": "dummy_remove_path",
                "delta_add_sig": "",
                "delta_remove_sig": "",
            },
        }
        status_path = os.path.join(app.config["DATA_DIR"], "delta_status.json")
        os.makedirs(os.path.dirname(status_path), exist_ok=True)
        with open(status_path, "w") as f:
            json.dump(status, f)

        resp = client.get("/api/v1/feeds/latest")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "generated"
        assert data["counts"]["added"] == 5
        assert data["counts"]["removed"] == 2

    def test_no_generation_on_repeated_calls(self, client):
        """Multiple calls should all return 'pending' (no on-demand generation)."""
        for _ in range(5):
            resp = client.get("/api/v1/feeds/latest")
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["status"] == "pending"


# ═══════════════════════════════════════════════════════════
# Download Endpoint
# ═══════════════════════════════════════════════════════════

class TestDownload:
    def test_unknown_file_returns_404(self, client):
        resp = client.get("/api/v1/feeds/download/evil_file.txt")
        assert resp.status_code == 404

    def test_allowed_file_before_generation(self, client):
        resp = client.get("/api/v1/feeds/download/delta_add.jsonl.gz")
        # File doesn't exist yet → 404
        assert resp.status_code == 404

    def test_download_has_content_length(self, client, app):
        """After generating a delta, the download should include Content-Length."""
        import gzip

        data_dir = app.config["DATA_DIR"]
        os.makedirs(data_dir, exist_ok=True)

        # Write a small test delta file
        delta_path = os.path.join(data_dir, "delta_add.jsonl.gz")
        with gzip.open(delta_path, "wt", encoding="utf-8") as f:
            f.write('{"value":"1.2.3.4","type":"ip","score":5.0}\n')

        expected_size = os.path.getsize(delta_path)

        resp = client.get("/api/v1/feeds/download/delta_add.jsonl.gz")
        assert resp.status_code == 200
        assert resp.headers.get("Content-Length") == str(expected_size)
        assert resp.headers.get("Content-Encoding") == "identity"
        assert resp.headers.get("Accept-Ranges") == "bytes"

    def test_chunk_endpoint_removed(self, client):
        """The /feeds/download/chunks/ route should no longer exist (404)."""
        resp = client.get("/api/v1/feeds/download/chunks/chunk_0.jsonl.gz")
        assert resp.status_code == 404


class TestFeedLatestNoChunks:
    def test_no_chunks_field_after_generation(self, client, app):
        """After generating deltas, the /feeds/latest response should NOT have chunks."""
        status = {
            "status": "generated",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "added": 10,
            "removed": 0,
            "files": {
                "delta_add": "dummy_add_path",
                "delta_remove": "dummy_remove_path",
                "delta_add_sig": "",
                "delta_remove_sig": "",
            },
        }
        status_path = os.path.join(app.config["DATA_DIR"], "delta_status.json")
        os.makedirs(os.path.dirname(status_path), exist_ok=True)
        with open(status_path, "w") as f:
            json.dump(status, f)

        resp = client.get("/api/v1/feeds/latest")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "generated"
        assert "chunks" not in data
        assert data["counts"]["added"] == 10
