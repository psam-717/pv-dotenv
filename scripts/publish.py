"""Publish pv-dotenv to TestPyPI using psamvault-stored token.

Usage: python scripts/publish_testpypi.py
Requires: twine installed, psamvault token stored as 'testpypi' API key.
"""
import subprocess
import sys

# The API key names in psamvault
API_KEY_NAME = "testpypi"
API_KEY_NAME_PROD = "pypi"

backend_url = "https://psam-vault-backend.onrender.com"


def _get_vault_token(name: str) -> str:
    """Fetch a psamvault API key value for twine."""
    # We call the psamvault API directly to get the token
    # This keeps everything in-memory
    import json
    import os
    import httpx
    import keyring
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    # Get auth from keychain
    vek_hex = keyring.get_password("psamvault", "session.vek")
    access_token = keyring.get_password("psamvault", "session.access_token")
    if not vek_hex or not access_token:
        raise RuntimeError("Run 'psamvault login' first — no VEK or token in keychain.")

    vek = bytes.fromhex(vek_hex)

    # Fetch encrypted API key entry
    resp = httpx.get(
        f"{backend_url}/apikeys/{name}",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"API key '{name}' not found in vault (HTTP {resp.status_code})")

    entry = resp.json()

    # Decrypt
    aesgcm = AESGCM(vek)
    nonce = bytes.fromhex(entry["iv"])
    ct = bytes.fromhex(entry["encrypted_blob"])
    plaintext = aesgcm.decrypt(nonce, ct, None)
    payload = json.loads(plaintext.decode())
    return payload["api_key"]


def _upload_to(repo_url: str, token: str):
    """Upload dist/* to the given PyPI repository."""
    result = subprocess.run(
        [sys.executable, "-m", "twine", "upload",
         "--repository-url", repo_url,
         "--non-interactive",
         "--username", "__token__",
         "--password", token,
         "dist/*"],
        text=True,
        capture_output=True,
        timeout=60,
    )
    print(result.stdout[-2000:] if len(result.stdout) > 2000 else result.stdout)
    if result.stderr:
        # Twine prints to stderr for warnings, not just errors
        print("STDERR:", result.stderr[-2000:] if len(result.stderr) > 2000 else result.stderr)
    return result.returncode


if __name__ == "__main__":
    # ── TestPyPI ──
    print("=" * 60)
    print("🔬 TestPyPI — fetching token from psamvault...")
    try:
        test_token = _get_vault_token(API_KEY_NAME)
        print(f"   ✅ Token fetched ({len(test_token)} chars)")
    except Exception as e:
        print(f"   ❌ Failed: {e}")
        sys.exit(1)

    print("   Uploading to test.pypi.org...")
    rc = _upload_to("https://test.pypi.org/legacy/", test_token)
    if rc == 0:
        print("   ✅ Published to TestPyPI!")
    else:
        print(f"   ❌ TestPyPI upload failed (rc={rc})")
        sys.exit(1)

    # ── PyPI ──
    print()
    print("=" * 60)
    print("🚀 PyPI — fetching token from psamvault...")
    try:
        prod_token = _get_vault_token(API_KEY_NAME_PROD)
        print(f"   ✅ Token fetched ({len(prod_token)} chars)")
    except Exception as e:
        print(f"   ❌ Failed: {e}")
        sys.exit(1)

    print("   Uploading to pypi.org...")
    rc = _upload_to("https://upload.pypi.org/legacy/", prod_token)
    if rc == 0:
        print("   ✅ Published to PyPI!")
    else:
        print(f"   ❌ PyPI upload failed (rc={rc})")
        sys.exit(1)
