"""
Ed25519 Signing Keypair Utility for VerificationId License Server
=================================================================
Usage:
  1. Inspect the currently configured `LICENSE_SIGNING_PRIVATE_KEY_B64` (from env or `.env`):
       python scripts/generate_signing_keypair.py --verify-current

  2. Generate a brand-new Ed25519 keypair (only if the prior private key was lost or for a fresh deployment):
       python scripts/generate_signing_keypair.py --generate

SECURITY:
  - Keep `LICENSE_SIGNING_PRIVATE_KEY_B64` ONLY in server environment variables (e.g. Render).
  - NEVER commit the private key to Git or embed it in the ANPR Gate desktop client.
  - Only the 32-byte public key (`PROD_LICENSE_PUBLIC_KEY_B64`) belongs in ANPR Gate (`app/core/license_check.py`).
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _load_priv_from_b64(raw_b64: str) -> Ed25519PrivateKey:
    text = (raw_b64 or "").strip()
    if not text:
        raise ValueError("Empty LICENSE_SIGNING_PRIVATE_KEY_B64")
    if text.startswith("-----BEGIN"):
        pem_text = text.replace("\\n", "\n")
        obj = serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)
        if not isinstance(obj, Ed25519PrivateKey):
            raise ValueError("PEM key is not Ed25519")
        return obj
    raw = base64.b64decode(text.encode("ascii"), validate=True)
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    obj = serialization.load_der_private_key(raw, password=None)
    if not isinstance(obj, Ed25519PrivateKey):
        raise ValueError("DER key is not Ed25519")
    return obj


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw_pub).decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify or generate Ed25519 signing keys for VerificationId.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify-current", action="store_true", help="Inspect active LICENSE_SIGNING_PRIVATE_KEY_B64 and print its public key.")
    group.add_argument("--generate", action="store_true", help="Generate a new Ed25519 private/public keypair.")
    args = parser.parse_args()

    if args.verify_current:
        env_val = (os.environ.get("LICENSE_SIGNING_PRIVATE_KEY_B64") or "").strip()
        if not env_val:
            env_file = Path(__file__).resolve().parent.parent / ".env"
            if env_file.is_file():
                for line in env_file.read_text(encoding="utf-8").splitlines():
                    s = line.strip()
                    if s.startswith("LICENSE_SIGNING_PRIVATE_KEY_B64="):
                        env_val = s.split("=", 1)[1].strip().strip('"').strip("'")
                        break
        if not env_val:
            print("STATUS: NOT CONFIGURED — LICENSE_SIGNING_PRIVATE_KEY_B64 is unset.")
            return 1
        try:
            priv = _load_priv_from_b64(env_val)
            print("STATUS: CONFIGURED")
            print(f"PROD_LICENSE_PUBLIC_KEY_B64={_pub_b64(priv)}")
            return 0
        except Exception as exc:
            print(f"STATUS: INVALID KEY — {exc}")
            return 2

    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_b64 = base64.b64encode(raw_priv).decode("ascii")
    pub_b64 = _pub_b64(priv)
    print("# Set on VerificationId server (Render Environment Variables) — KEEP SECRET:")
    print(f"LICENSE_SIGNING_PRIVATE_KEY_B64={priv_b64}")
    print()
    print("# Set in ANPR Gate client (app/core/license_check.py) — PUBLIC KEY:")
    print(f'PROD_LICENSE_PUBLIC_KEY_B64 = "{pub_b64}"')
    return 0


if __name__ == "__main__":
    sys.exit(main())
