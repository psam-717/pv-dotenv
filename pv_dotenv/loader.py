"""Core module for resolving psamvault: placeholders into real values.

Provides two public functions:

    resolve_dotenv(path, ...)  — parse and resolve, return dict
    load_dotenv(path, ...)     — parse, resolve, and set os.environ
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

import httpx
import keyring

_BACKEND_DEFAULT = "https://psam-vault-backend.onrender.com"
_KEYRING_SERVICE = "psamvault"
_PLACEHOLDER_PREFIX = "psamvault:"

# ── Auth helpers — Path A (keychain) + Path B (env vars) ──────────────────


def _get_keychain_value(key: str) -> Optional[str]:
    """Read a value from the OS keychain under the psamvault service.

    Returns None if the key doesn't exist in the keychain.
    """
    try:
        return keyring.get_password(_KEYRING_SERVICE, key)
    except Exception:
        return None


def _get_vek() -> bytes:
    """Return the Vault Encryption Key as 32 raw bytes.

    Resolution order:
        1. OS keychain (Path A — from ``psamvault login``)
        2. ``PSAMVAULT_VEK`` environment variable (Path B — for Docker/CI)

    Raises:
        RuntimeError: If neither source provides a VEK.
    """
    hex_key = _get_keychain_value("session.vek")
    if hex_key:
        return bytes.fromhex(hex_key)
    hex_key = os.environ.get("PSAMVAULT_VEK")
    if hex_key:
        return bytes.fromhex(hex_key)
    raise RuntimeError(
        "No Vault Encryption Key (VEK) found.\n"
        "  Path A: Run 'psamvault login' to store the VEK in your OS keychain.\n"
        "  Path B: Set the PSAMVAULT_VEK environment variable.\n"
        "  You can export the VEK with: psamvault vek export"
    )


def _get_access_token() -> str:
    """Return a valid Bearer access token for the psamvault backend.

    Resolution order:
        1. OS keychain (Path A — from ``psamvault login``)
        2. Keychain refresh (auto-refresh if access token is missing but
           refresh token exists)
        3. ``PSAMVAULT_TOKEN`` environment variable (Path B — for Docker/CI)

    Raises:
        RuntimeError: If no token can be obtained.
    """
    token = _get_keychain_value("session.access_token")
    if token:
        return token

    # Auto-refresh: if no access token but we have a refresh token, use it
    refresh_token = _get_keychain_value("session.refresh_token")
    if refresh_token:
        try:
            new_token = _refresh_access_token()
            return new_token
        except RuntimeError:
            pass  # fall through to env var / error

    token = os.environ.get("PSAMVAULT_TOKEN")
    if token:
        return token

    raise RuntimeError(
        "No access token found.\n"
        "  Path A: Run 'psamvault login' to store a token in your OS keychain.\n"
        "  Path B: Set the PSAMVAULT_TOKEN environment variable."
    )


def _get_backend_url() -> str:
    """Return the psamvault backend API base URL."""
    return os.environ.get("PSAMVAULT_API_URL", _BACKEND_DEFAULT)


def _refresh_access_token() -> str:
    """Exchange the refresh token for a new access token.

    POST /auth/refresh with the stored refresh token.
    On success, updates both tokens in the OS keychain and returns
    the new access token.

    Raises:
        RuntimeError: If the refresh token is missing or the server
                      rejects it (session truly expired).
    """
    refresh_token = _get_keychain_value("session.refresh_token")
    if not refresh_token:
        raise RuntimeError(
            "Session expired. Run 'psamvault login' to re-authenticate."
        )

    backend = _get_backend_url()
    resp = httpx.post(
        f"{backend}/auth/refresh",
        json={"refresh_token": refresh_token},
        timeout=15,
    )
    if resp.status_code != 200:
        raise RuntimeError(
            "Session expired. Run 'psamvault login' to re-authenticate."
        )

    data = resp.json()
    new_access = data["access_token"]
    new_refresh = data.get("refresh_token", refresh_token)

    # Persist both tokens
    keyring.set_password(_KEYRING_SERVICE, "session.access_token", new_access)
    keyring.set_password(_KEYRING_SERVICE, "session.refresh_token", new_refresh)

    return new_access


def _authenticated_get(url: str, token: str, timeout: int = 10) -> httpx.Response:
    """GET with Bearer auth, auto-refreshing the token on 401.

    If the server returns 401, this function:
        1. Calls ``_refresh_access_token()`` to get a fresh token
        2. Retries the original request with the new token
        3. Returns the response (or raises on second 401)

    Args:
        url:     Full URL to GET.
        token:   Current Bearer access token.
        timeout: Request timeout in seconds.

    Returns:
        The HTTP response (status may be non-200 on retry).
    """
    headers = {"Authorization": f"Bearer {token}"}
    resp = httpx.get(url, headers=headers, timeout=timeout)

    if resp.status_code == 401:
        new_token = _refresh_access_token()
        headers = {"Authorization": f"Bearer {new_token}"}
        resp = httpx.get(url, headers=headers, timeout=timeout)

    return resp


# ── Crypto helpers (mirrors mcp_server/crypto.py logic) ───────────────────


def _decrypt_api_key(vek: bytes, encrypted_blob: str, iv: str) -> dict:
    """Decrypt an API key entry using AES-256-GCM.

    Args:
        vek:             32-byte Vault Encryption Key.
        encrypted_blob:  Hex-encoded ciphertext (Fernet-compatible).
        iv:              Hex-encoded 12-byte initialisation vector.

    Returns:
        Decrypted payload dict with keys ``service``, ``api_key``, ``notes``.

    Raises:
        ValueError: If decryption fails (wrong VEK, corrupted blob).
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        nonce = bytes.fromhex(iv)
        ct = bytes.fromhex(encrypted_blob)
        aesgcm = AESGCM(vek)
        plaintext = aesgcm.decrypt(nonce, ct, None)
    except Exception as exc:
        raise ValueError(f"Decryption failed: {exc}") from exc
    return json.loads(plaintext.decode())


# ── Single-value resolution ───────────────────────────────────────────────


def resolve_value(name: str, *, project_name: Optional[str] = None) -> str:
    """Fetch and decrypt a single ``psamvault:``-referenced value.

    Resolution order:
        1. API key entry by exact ``name``
        2. API key entry by ``project_name/.env/name``
        3. Vault entry by ``name``

    Args:
        name:         The key name from the placeholder (e.g. ``"DATABASE_URL"``).
        project_name: Optional project scope. If provided, also tries
                      ``project_name/.env/name``.

    Returns:
        The decrypted plaintext credential value.

    Raises:
        RuntimeError: If the credential is not found or cannot be decrypted.
    """
    backend = _get_backend_url()
    token = _get_access_token()
    vek = _get_vek()

    # Build the list of names to try
    names_to_try: list[str] = [name]
    if project_name:
        names_to_try.insert(0, f"{project_name}/.env/{name}")

    encrypted_entry: Optional[dict] = None
    used_name: Optional[str] = None

    for try_name in names_to_try:
        encrypted_entry = None
        resp = _authenticated_get(
            f"{backend}/apikeys/{try_name}",
            token=token,
            timeout=10,
        )
        if resp.status_code == 200:
            encrypted_entry = resp.json()
            used_name = try_name
            break
        # 401 means refresh failed — session truly expired
        if resp.status_code == 401:
            raise RuntimeError(
                "Session expired. Run 'psamvault login' to re-authenticate."
            )

    # Fallback to vault entries
    if encrypted_entry is None:
        resp = _authenticated_get(
            f"{backend}/vault/{name}",
            token=token,
            timeout=10,
        )
        if resp.status_code == 200:
            encrypted_entry = resp.json()
            used_name = name

    if encrypted_entry is None:
        tried = ", ".join(names_to_try)
        raise RuntimeError(
            f"Credential '{name}' not found.\n"
            f"  Tried: {tried}\n"
            f"  Tried vault entry: {name}\n"
            "  Ensure the credential exists in your psamvault vault."
        )

    # Decrypt
    try:
        decrypted = _decrypt_api_key(
            vek=vek,
            encrypted_blob=encrypted_entry["encrypted_blob"],
            iv=encrypted_entry["iv"],
        )
    except (KeyError, ValueError) as exc:
        raise RuntimeError(
            f"Failed to decrypt credential '{used_name}': {exc}"
        ) from exc

    # Return the value — API keys store under "api_key", vault under "password"
    return decrypted.get("api_key") or decrypted.get("password", "")


# ── .env parsing (simple — no external dotenv dependency) ─────────────────


def _parse_env_lines(lines: list[str]) -> list[tuple[str, str, bool]]:
    """Parse .env lines into (key, raw_value, is_psamvault) tuples.

    Handles:
        - ``KEY=VALUE``
        - ``export KEY=VALUE``
        - Quoted values (single and double)
        - Comments (``# ...``)
        - Empty lines
    """
    results: list[tuple[str, str, bool]] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Strip leading "export "
        if line.startswith("export "):
            line = line[7:].strip()

        # Split on first =
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()

        if not key:
            continue

        # Strip surrounding quotes
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]

        is_psamvault = value.startswith(_PLACEHOLDER_PREFIX)
        results.append((key, value, is_psamvault))

    return results


# ── Public API ────────────────────────────────────────────────────────────


def resolve_dotenv(
    path: str | Path = ".env",
    *,
    project_name: Optional[str] = None,
    override: bool = False,
) -> dict[str, str]:
    """Parse a ``.env`` file and resolve all ``psamvault:`` placeholders.

    Unlike ``load_dotenv``, this function does **not** modify ``os.environ``.
    Use it when you want to inspect resolved values before deciding what to do.

    Args:
        path:         Path to the ``.env`` file (default: ``".env"`` in CWD).
        project_name: Optional project name for scoped lookups.
        override:     If ``True``, resolve even if the key already exists
                      in ``os.environ`` (default: ``False`` — skip if already set).

    Returns:
        A dict mapping every key in the ``.env`` file to its resolved value.
        Non-``psamvault:`` values are included unchanged.

    Raises:
        FileNotFoundError: If the ``.env`` file does not exist.
        RuntimeError:      If a ``psamvault:`` value cannot be resolved.
    """
    env_path = Path(path)
    if not env_path.exists():
        raise FileNotFoundError(f".env file not found: {env_path.resolve()}")

    lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    parsed = _parse_env_lines(lines)

    result: dict[str, str] = {}
    errors: list[str] = []

    for key, raw_value, is_psamvault in parsed:
        if not is_psamvault:
            result[key] = raw_value
            continue

        # Check override
        if not override and key in os.environ:
            result[key] = os.environ[key]
            continue

        try:
            # Extract the vault entry name after "psamvault:"
            vault_name = raw_value[len(_PLACEHOLDER_PREFIX):]
            resolved = resolve_value(
                vault_name,
                project_name=project_name,
            )
            result[key] = resolved
        except Exception as exc:
            errors.append(f"  {key}: {exc}")

    if errors:
        raise RuntimeError(
            f"Failed to resolve {len(errors)} credential(s):\n"
            + "\n".join(errors)
        )

    return result


def load_dotenv(
    path: str | Path = ".env",
    *,
    project_name: Optional[str] = None,
    override: bool = False,
) -> int:
    """Drop-in replacement for ``dotenv.load_dotenv``.

    Parses the ``.env`` file, resolves ``psamvault:`` placeholders by fetching
    and decrypting the real values from the psamvault vault, then sets each
    resolved value into ``os.environ``.

    Non-``psamvault:`` values (like ``NODE_ENV=production``) pass through
    unchanged — exactly like regular ``python-dotenv``.

    Args:
        path:         Path to the ``.env`` file (default: ``".env"`` in CWD).
        project_name: Optional project name. Keys stored via
                      ``scan_and_protect(project_name="...")`` use the format
                      ``project/.env/KEY`` — pass ``project_name`` here so the
                      SDK knows to look under that namespace.
        override:     If ``False`` (default), existing environment variables
                      are NOT overwritten. Set to ``True`` to force override.

    Returns:
        Number of keys resolved and set into ``os.environ``.

    Raises:
        FileNotFoundError: If the ``.env`` file does not exist.
        RuntimeError:      If a ``psamvault:`` value cannot be resolved.

    Example::

        # Before (regular python-dotenv):
        from dotenv import load_dotenv
        load_dotenv()

        # After (pv-dotenv):
        from pv_dotenv import load_dotenv
        load_dotenv()

        # With project scoping:
        load_dotenv(project_name="my-project")

    ``.env`` file with mixed values::

        DATABASE_URL=psamvault:DATABASE_URL
        NODE_ENV=production
        DEBUG=true

    After ``load_dotenv()``:

    - ``os.environ["DATABASE_URL"]`` → resolved from vault
    - ``os.environ["NODE_ENV"]`` → ``"production"``
    - ``os.environ["DEBUG"]`` → ``"true"``
    """
    resolved = resolve_dotenv(
        path=path,
        project_name=project_name,
        override=override,
    )

    set_count = 0
    for key, value in resolved.items():
        if not override and key in os.environ:
            continue  # already set, skip (safety)
        os.environ[key] = value
        if key in os.environ:  # confirm it was set
            set_count += 1

    return set_count
