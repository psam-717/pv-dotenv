"""Tests for pv_dotenv.loader — mocked backend + keychain."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import httpx
import keyring
import pytest

from pv_dotenv.loader import (
    _get_vek,
    _get_access_token,
    _get_backend_url,
    _parse_env_lines,
    _decrypt_api_key,
    resolve_value,
    load_dotenv,
    resolve_dotenv,
)


# ── Fixtures ──────────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _patch_keyring():
    """Replace keyring with an in-memory store for all tests."""
    _store: dict[str, str] = {}

    def _mock_get_password(service: str, key: str) -> str | None:
        return _store.get(f"{service}:{key}")

    def _mock_set_password(service: str, key: str, value: str) -> None:
        _store[f"{service}:{key}"] = value

    with patch.object(keyring, "get_password", _mock_get_password):
        with patch.object(keyring, "set_password", _mock_set_password):
            yield


@pytest.fixture(autouse=True)
def _clear_env():
    """Clear relevant env vars before each test."""
    for var in ("PSAMVAULT_VEK", "PSAMVAULT_TOKEN", "PSAMVAULT_API_URL"):
        os.environ.pop(var, None)
    yield


@pytest.fixture
def sample_vek() -> bytes:
    """A deterministic 32-byte VEK."""
    return bytes(range(32))


@pytest.fixture
def sample_access_token() -> str:
    return "test_access_token_abc123"


def _encrypt_for_test(vek: bytes, payload: dict) -> tuple[str, str]:
    """Helper: encrypt a dict and return (encrypted_blob_hex, iv_hex)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import secrets

    aesgcm = AESGCM(vek)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, json.dumps(payload).encode(), None)
    return ct.hex(), nonce.hex()


# ── Tests: _get_vek ──────────────────────────────────────────────────────


class TestGetVek:
    def test_keychain_path(self, sample_vek):
        """Path A: returns VEK from keychain."""
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        assert _get_vek() == sample_vek

    def test_env_var_path(self, sample_vek):
        """Path B: returns VEK from PSAMVAULT_VEK env var."""
        os.environ["PSAMVAULT_VEK"] = sample_vek.hex()
        assert _get_vek() == sample_vek

    def test_keychain_preferred_over_env(self, sample_vek):
        """Keychain takes priority over env var."""
        other_key = b"\x01" * 32
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        os.environ["PSAMVAULT_VEK"] = other_key.hex()
        assert _get_vek() == sample_vek

    def test_missing_vek(self):
        """Raises RuntimeError if no VEK available."""
        with pytest.raises(RuntimeError, match="No Vault Encryption Key"):
            _get_vek()


# ── Tests: _get_access_token ─────────────────────────────────────────────


class TestGetAccessToken:
    def test_keychain_path(self):
        """Path A: returns token from keychain."""
        keyring.set_password("psamvault", "session.access_token", "keychain_token")
        assert _get_access_token() == "keychain_token"

    def test_env_var_path(self):
        """Path B: returns token from PSAMVAULT_TOKEN env var."""
        os.environ["PSAMVAULT_TOKEN"] = "env_token"
        assert _get_access_token() == "env_token"

    def test_missing_token(self):
        """Raises RuntimeError if no token available."""
        with pytest.raises(RuntimeError, match="No access token found"):
            _get_access_token()


# ── Tests: _get_backend_url ──────────────────────────────────────────────


class TestGetBackendUrl:
    def test_default(self):
        assert _get_backend_url() == "https://psam-vault-backend.onrender.com"

    def test_from_env(self):
        os.environ["PSAMVAULT_API_URL"] = "https://custom.example.com"
        assert _get_backend_url() == "https://custom.example.com"


# ── Tests: _parse_env_lines ──────────────────────────────────────────────


class TestParseEnvLines:
    def test_simple_key_value(self):
        lines = ["DATABASE_URL=psamvault:DB_URL"]
        result = _parse_env_lines(lines)
        assert result == [("DATABASE_URL", "psamvault:DB_URL", True)]

    def test_non_psamvault_passthrough(self):
        lines = ["NODE_ENV=production"]
        result = _parse_env_lines(lines)
        assert result == [("NODE_ENV", "production", False)]

    def test_export_prefix(self):
        lines = ['export DATABASE_URL=psamvault:DB_URL']
        result = _parse_env_lines(lines)
        assert result == [("DATABASE_URL", "psamvault:DB_URL", True)]

    def test_quoted_values(self):
        lines = ['DATABASE_URL="psamvault:DB_URL"']
        result = _parse_env_lines(lines)
        assert result == [("DATABASE_URL", "psamvault:DB_URL", True)]

    def test_comments_and_blanks(self):
        lines = [
            "# This is a comment",
            "",
            "DATABASE_URL=psamvault:DB_URL",
            "   ",
        ]
        result = _parse_env_lines(lines)
        assert result == [("DATABASE_URL", "psamvault:DB_URL", True)]

    def test_mixed_values(self):
        lines = [
            "DATABASE_URL=psamvault:DB_URL",
            "NODE_ENV=production",
            "JWT_SECRET=psamvault:JWT",
            "DEBUG=true",
        ]
        result = _parse_env_lines(lines)
        assert result == [
            ("DATABASE_URL", "psamvault:DB_URL", True),
            ("NODE_ENV", "production", False),
            ("JWT_SECRET", "psamvault:JWT", True),
            ("DEBUG", "true", False),
        ]

    def test_invalid_line_no_equals(self):
        lines = ["INVALID_LINE"]
        assert _parse_env_lines(lines) == []


# ── Tests: _decrypt_api_key ──────────────────────────────────────────────


class TestDecryptApiKey:
    def test_decrypts_correctly(self, sample_vek):
        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "test",
            "api_key": "sk-abc123",
            "notes": "test entry",
        })
        result = _decrypt_api_key(sample_vek, blob, iv)
        assert result == {"service": "test", "api_key": "sk-abc123", "notes": "test entry"}

    def test_wrong_vek_raises(self, sample_vek):
        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "test", "api_key": "secret",
        })
        wrong_key = b"\x00" * 32
        with pytest.raises(ValueError, match="Decryption failed"):
            _decrypt_api_key(wrong_key, blob, iv)


# ── Tests: resolve_value ─────────────────────────────────────────────────


class TestResolveValue:
    def test_resolves_api_key_entry(self, sample_vek, sample_access_token, httpx_mock):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "xAI", "api_key": "sk-real-secret",
        })

        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/DATABASE_URL",
            json={"encrypted_blob": blob, "iv": iv},
        )

        result = resolve_value("DATABASE_URL")
        assert result == "sk-real-secret"

    def test_project_scoped_lookup(self, sample_vek, sample_access_token, httpx_mock):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "xAI", "api_key": "project-secret",
        })

        # Project-scoped URL should be tried first
        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/my-project/.env/DATABASE_URL",
            json={"encrypted_blob": blob, "iv": iv},
        )

        result = resolve_value("DATABASE_URL", project_name="my-project")
        assert result == "project-secret"

    def test_fallback_to_vault_entry(self, sample_vek, sample_access_token, httpx_mock):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "username": "user", "password": "vault-password",
        })

        # API key returns 404, vault entry returns 200
        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/DB_PASS",
            status_code=404,
        )
        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/vault/DB_PASS",
            json={"encrypted_blob": blob, "iv": iv},
        )

        result = resolve_value("DB_PASS")
        assert result == "vault-password"

    def test_not_found_raises(self, sample_vek, sample_access_token, httpx_mock):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/MISSING",
            status_code=404,
        )
        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/vault/MISSING",
            status_code=404,
        )

        with pytest.raises(RuntimeError, match="not found"):
            resolve_value("MISSING")


# ── Tests: resolve_dotenv ────────────────────────────────────────────────


class TestResolveDotenv:
    def test_resolves_mixed_env(self, sample_vek, sample_access_token, httpx_mock, tmp_path):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "Neon", "api_key": "postgresql://real-url/db",
        })

        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/DATABASE_URL",
            json={"encrypted_blob": blob, "iv": iv},
        )

        env_file = tmp_path / ".env"
        env_file.write_text(
            "DATABASE_URL=psamvault:DATABASE_URL\n"
            "NODE_ENV=production\n"
        )

        result = resolve_dotenv(path=str(env_file))
        assert result["DATABASE_URL"] == "postgresql://real-url/db"
        assert result["NODE_ENV"] == "production"

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            resolve_dotenv(path="/nonexistent/.env")


# ── Tests: load_dotenv ───────────────────────────────────────────────────


class TestLoadDotenv:
    def test_sets_os_environ(self, sample_vek, sample_access_token, httpx_mock, tmp_path):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "xAI", "api_key": "grok-secret",
        })

        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/GROK_KEY",
            json={"encrypted_blob": blob, "iv": iv},
        )

        env_file = tmp_path / ".env"
        env_file.write_text("GROK_KEY=psamvault:GROK_KEY")

        count = load_dotenv(path=str(env_file))
        assert count == 1
        assert os.environ["GROK_KEY"] == "grok-secret"

    def test_override_false_skips_existing(self, sample_vek, sample_access_token, tmp_path):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        os.environ["MY_KEY"] = "existing-value"

        env_file = tmp_path / ".env"
        env_file.write_text("MY_KEY=psamvault:MY_KEY")

        count = load_dotenv(path=str(env_file), override=False)
        # The key exists — should skip, so count should be 1
        # (resolved_value returns the existing os.environ value)
        assert os.environ["MY_KEY"] == "existing-value"

    def test_override_true_replaces(self, sample_vek, sample_access_token, httpx_mock, tmp_path):
        keyring.set_password("psamvault", "session.vek", sample_vek.hex())
        keyring.set_password("psamvault", "session.access_token", sample_access_token)

        blob, iv = _encrypt_for_test(sample_vek, {
            "service": "Test", "api_key": "new-value",
        })

        httpx_mock.add_response(
            method="GET",
            url=f"{_get_backend_url()}/apikeys/MY_KEY",
            json={"encrypted_blob": blob, "iv": iv},
        )

        os.environ["MY_KEY"] = "old-value"

        env_file = tmp_path / ".env"
        env_file.write_text("MY_KEY=psamvault:MY_KEY")

        count = load_dotenv(path=str(env_file), override=True)
        assert os.environ["MY_KEY"] == "new-value"

    def test_non_psamvault_values_passthrough(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text("NODE_ENV=production\nDEBUG=true")

        count = load_dotenv(path=str(env_file))
        assert count == 2
        assert os.environ["NODE_ENV"] == "production"
        assert os.environ["DEBUG"] == "true"
