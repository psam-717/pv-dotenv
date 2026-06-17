"""Publish pv-dotenv to TestPyPI using a psamvault-stored API key.

Usage: python scripts/publish_testpypi.py

Requires: twine installed, API key stored as 'testpypi' in psamvault.
"""
import json
import subprocess
import sys

import httpx
import keyring
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BACKEND = "https://psam-vault-backend.onrender.com"
NAME = "testpypi"  # psamvault API key name


def _get_credential(name: str) -> str:
    vek_hex = keyring.get_password("psamvault", "session.vek")
    token = keyring.get_password("psamvault", "session.access_token")
    if not vek_hex or not token:
        raise RuntimeError("Run 'psamvault login' first")

    vek = bytes.fromhex(vek_hex)

    resp = httpx.get(
        f"{BACKEND}/apikeys/{name}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"'{name}' not found (HTTP {resp.status_code})")

    entry = resp.json()
    aesgcm = AESGCM(vek)
    ct = bytes.fromhex(entry["encrypted_blob"])
    nonce = bytes.fromhex(entry["iv"])
    plaintext = aesgcm.decrypt(nonce, ct, None)
    return json.loads(plaintext.decode())["api_key"]


if __name__ == "__main__":
    print("🔑 Fetching TestPyPI token from psamvault...")
    try:
        token = _get_credential(NAME)
        print(f"   ✅ Token retrieved ({len(token)} chars)")
    except Exception as e:
        print(f"   ❌ {e}")
        sys.exit(1)

    print("📦 Uploading to test.pypi.org...")
    result = subprocess.run(
        [sys.executable, "-m", "twine", "upload",
         "--repository-url", "https://test.pypi.org/legacy/",
         "--non-interactive",
         "--username", "__token__",
         "--password", token,
         "dist/*"],
        text=True, capture_output=True, timeout=60,
    )
    if result.stdout:
        print(result.stdout[-2000:])
    if result.stderr:
        print(result.stderr[-2000:])
    if result.returncode == 0:
        print("✅ Published to TestPyPI!")
    else:
        print(f"❌ Failed (rc={result.returncode})")
