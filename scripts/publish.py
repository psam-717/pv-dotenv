"""Publish pv-dotenv to PyPI using run_with_credential from psamvault MCP.

This script is called by the CI/CD pipeline.
The actual credential injection happens via the MCP tool,
not raw httpx calls.

Usage: This is a helper script — the MCP tool runs twine directly.
"""
import subprocess
import sys


if __name__ == "__main__":
    result = subprocess.run(
        [sys.executable, "-m", "twine", "upload", "dist/*"],
        text=True,
        capture_output=True,
        timeout=60,
    )
    print(result.stdout[-2000:] if len(result.stdout) > 2000 else result.stdout)
    if result.stderr:
        print("STDERR:", result.stderr[-2000:] if len(result.stderr) > 2000 else result.stderr)
    sys.exit(result.returncode)
