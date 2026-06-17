"""pv-dotenv — resolve psamvault: placeholders at runtime."""

__version__ = "0.1.0"

from pv_dotenv.loader import load_dotenv, resolve_dotenv

__all__ = ["load_dotenv", "resolve_dotenv"]
