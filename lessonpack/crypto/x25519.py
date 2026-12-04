"""Re-export X25519 from the Ed25519 module to keep imports tidy."""
from .ed25519 import (
    x25519,
    x25519_keypair,
    x25519_public_key,
)

__all__ = ["x25519", "x25519_keypair", "x25519_public_key"]
