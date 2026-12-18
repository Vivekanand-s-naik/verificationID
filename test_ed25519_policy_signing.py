"""
Ed25519 Remote-Policy Signing Verification Tests (Disposable Test Keys Only)
=============================================================================
Thoroughly tests `VerificationId`'s `LICENSE_SIGNING_PRIVATE_KEY_B64` key loader,
signing diagnostics, and `/api/v1/system-policy/sync` envelope signing using
strictly disposable in-memory Ed25519 test keys.

Never reads, prints, generates, or replaces any production signing key.

Covers:
  1. Valid signatures across all supported private-key formats:
       - standard Base64 of raw 32-byte Ed25519 private seed (canonical Render format)
       - standard Base64 of PKCS#8 DER Ed25519 private key
       - unencrypted PKCS#8 PEM (multi-line and Render single-line escaped `\\n`)
  2. Invalid signatures (flipped signature bytes, tampered payload, truncated signature,
     unsupported algorithm)
  3. Mismatched keys (wrong disposable public key, mismatch against client production
     public key, accidental public-key-in-private-var detection)
  4. Missing configuration (unset, empty, whitespace-only)
  5. Malformed key values (non-Base64 symbols wrapping valid key, URL-safe Base64,
     unpadded Base64, wrong raw byte lengths, RSA PEM/DER keys, garbage text,
     corrupted PEM, encrypted PEM)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi.testclient import TestClient

os.environ["SKIP_INIT_DB_ON_IMPORT"] = "1"
os.environ["DATABASE_URL"] = "postgresql://mock/test"
os.environ["LICENSE_ADMIN_TOKEN"] = "test-ed25519-admin-secret"
os.environ["ADMIN_USERNAME"] = "test-ed25519-owner"
os.environ["ADMIN_PASSWORD"] = "test-ed25519-password"

import license_server as srv
from scripts.generate_signing_keypair import _load_priv_from_b64, _pub_b64
from system_engine_catalog import compute_policy_sha256
from test_license_server import FakePostgresDB

# Expected client embedded public key (public material only; checked read-only for mismatch test)
CLIENT_PROD_PUBLIC_KEY_B64 = "AD/rUEg6rjc8321dud/lGxfeVQi/D5+z/pzRbBrXQcM="


def _make_disposable_ed25519_bundle() -> dict:
    """Create a fresh disposable in-memory Ed25519 keypair in every supported encoding."""
    # Ensure raw seed base64 includes '+' or '/' so URL-safe mismatch tests always differ.
    while True:
        priv = Ed25519PrivateKey.generate()
        raw_priv = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        raw_priv_b64 = base64.b64encode(raw_priv).decode("ascii")
        if "+" in raw_priv_b64 or "/" in raw_priv_b64:
            break

    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    der_priv = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pem_priv = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return {
        "priv": priv,
        "pub": Ed25519PublicKey.from_public_bytes(raw_pub),
        "raw_priv": raw_priv,
        "raw_priv_b64": raw_priv_b64,
        "raw_priv_urlsafe_b64": base64.urlsafe_b64encode(raw_priv).decode("ascii"),
        "der_priv_b64": base64.b64encode(der_priv).decode("ascii"),
        "pem_priv": pem_priv,
        "pem_priv_escaped_newlines": pem_priv.replace("\n", "\\n"),
        "pub_b64": base64.b64encode(raw_pub).decode("ascii"),
    }


@pytest.fixture
def server_ctx(monkeypatch):
    db = FakePostgresDB()
    monkeypatch.setenv("LICENSE_ADMIN_TOKEN", "test-ed25519-admin-secret")
    monkeypatch.setattr(srv, "get_db", db.connect)
    srv._LOGIN_ATTEMPTS.clear()
    srv._UNKNOWN_KEY_ATTEMPTS.clear()

    now = datetime.now(timezone.utc)
    db.licenses["LIC-SIGN-TEST-01"] = {
        "license_key": "LIC-SIGN-TEST-01",
        "status": "active",
        "plan": "annual",
        "expires_at": now + timedelta(days=365),
        "has_paid_renewal": True,
        "device_id": "device-sign-test-0001",
        "app_version": "1.3.3",
        "last_seen": now,
        "note": "Signing test license",
        "label": "Signing Test Gate",
        "activated_at": now - timedelta(days=1),
        "trial_days": 180,
        "allow_repeat_trial": False,
    }
    client = TestClient(srv.app)
    headers = {"X-Admin-Token": "test-ed25519-admin-secret"}
    # Publish a non-empty enforced policy so sync always returns meaningful rules
    put_res = client.put(
        "/api/v1/admin/system-policies/LIC-SIGN-TEST-01",
        headers=headers,
        json={
            "rules": {
                "detection_confidence": {"mode": "enforced", "value": 0.44},
                "allow_data_purge": {"mode": "enforced", "value": False},
            },
            "note": "Disposable signing verification policy",
        },
    )
    assert put_res.status_code == 200
    return {"db": db, "client": client, "admin_headers": headers}


@pytest.mark.parametrize(
    "format_key",
    ["raw_priv_b64", "der_priv_b64", "pem_priv", "pem_priv_escaped_newlines"],
)
def test_valid_disposable_key_formats_sign_and_verify_remote_policy(server_ctx, monkeypatch, format_key):
    kp = _make_disposable_ed25519_bundle()
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", kp[format_key])

    # CLI helper and server loader must agree on key loading and derived public key
    cli_priv = _load_priv_from_b64(kp[format_key])
    assert _pub_b64(cli_priv) == kp["pub_b64"]

    status = srv._get_ed25519_signing_status()
    assert status["signing_configured"] is True
    assert status["signing_public_key_b64"] == kp["pub_b64"]
    assert status["signing_error_code"] is None
    assert status["signing_warning"] is None

    # Admin catalog endpoint reports active signing and exact matching public key
    cat = server_ctx["client"].get(
        "/api/v1/admin/system-policy/catalog", headers=server_ctx["admin_headers"]
    ).json()
    assert cat["signing_configured"] is True
    assert cat["signing_public_key_b64"] == kp["pub_b64"]

    # Client sync endpoint returns a validly signed Ed25519 envelope
    resp = server_ctx["client"].post(
        "/api/v1/system-policy/sync",
        headers={"X-License-Key": "LIC-SIGN-TEST-01", "X-Device-Id": "device-sign-test-0001"},
        json={
            "license_key": "LIC-SIGN-TEST-01",
            "device_id": "device-sign-test-0001",
            "app_version": "1.3.3",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["signing_configured"] is True
    signed = body["signed_policy"]
    assert signed is not None and signed["alg"] == "Ed25519"

    payload_bytes = base64.b64decode(signed["payload_b64"], validate=True)
    sig_bytes = base64.b64decode(signed["signature_b64"], validate=True)
    assert len(sig_bytes) == 64
    kp["pub"].verify(sig_bytes, payload_bytes)

    claims = json.loads(payload_bytes.decode("utf-8"))
    assert claims["v"] == 1
    assert claims["typ"] == "system_policy"
    assert claims["device_id"] == "device-sign-test-0001"
    assert claims["license_key_sha256"] == hashlib.sha256(b"LIC-SIGN-TEST-01").hexdigest()
    assert claims["policy_version"] == 1
    assert claims["policy_sha256"] == compute_policy_sha256(claims["rules"])


def test_invalid_signatures_and_tampered_payload_fail_verification(server_ctx, monkeypatch):
    kp = _make_disposable_ed25519_bundle()
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", kp["raw_priv_b64"])

    body = server_ctx["client"].post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-SIGN-TEST-01", "device_id": "device-sign-test-0001"},
    ).json()
    signed = body["signed_policy"]
    payload_bytes = base64.b64decode(signed["payload_b64"], validate=True)
    sig_bytes = base64.b64decode(signed["signature_b64"], validate=True)

    # 1. Single bit flip in signature is rejected
    bad_sig = bytearray(sig_bytes)
    bad_sig[0] ^= 0x01
    with pytest.raises(InvalidSignature):
        kp["pub"].verify(bytes(bad_sig), payload_bytes)

    # 2. Tampered payload (flipping enforced rule) fails verification
    tampered_claims = json.loads(payload_bytes.decode("utf-8"))
    tampered_claims["rules"]["allow_data_purge"]["value"] = True
    tampered_bytes = json.dumps(tampered_claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    with pytest.raises(InvalidSignature):
        kp["pub"].verify(sig_bytes, tampered_bytes)

    # 3. Truncated signature fails verification
    with pytest.raises(InvalidSignature):
        kp["pub"].verify(sig_bytes[:32], payload_bytes)


def test_mismatched_keys_and_accidental_public_key_paste_detection(server_ctx, monkeypatch):
    kp_a = _make_disposable_ed25519_bundle()
    kp_b = _make_disposable_ed25519_bundle()
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", kp_a["raw_priv_b64"])

    body = server_ctx["client"].post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-SIGN-TEST-01", "device_id": "device-sign-test-0001"},
    ).json()
    signed = body["signed_policy"]
    payload_bytes = base64.b64decode(signed["payload_b64"], validate=True)
    sig_bytes = base64.b64decode(signed["signature_b64"], validate=True)

    # Verification fails against another disposable keypair's public key
    with pytest.raises(InvalidSignature):
        kp_b["pub"].verify(sig_bytes, payload_bytes)

    # Verification fails against the desktop client's trusted production public key
    prod_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(CLIENT_PROD_PUBLIC_KEY_B64, validate=True))
    with pytest.raises(InvalidSignature):
        prod_pub.verify(sig_bytes, payload_bytes)

    # If someone mistakenly pastes a 32-byte PUBLIC key into LICENSE_SIGNING_PRIVATE_KEY_B64,
    # the derived signing_public_key_b64 will NOT match the pasted public key (key-match diagnostic check).
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", CLIENT_PROD_PUBLIC_KEY_B64)
    st = srv._get_ed25519_signing_status()
    assert st["signing_public_key_b64"] != CLIENT_PROD_PUBLIC_KEY_B64


@pytest.mark.parametrize("missing_val", [None, "", "   \t\n  "])
def test_missing_signing_key_configuration_reports_unconfigured_and_returns_unsigned(
    server_ctx, monkeypatch, missing_val
):
    if missing_val is None:
        monkeypatch.delenv("LICENSE_SIGNING_PRIVATE_KEY_B64", raising=False)
    else:
        monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", missing_val)

    assert srv._load_ed25519_private_key() is None
    st = srv._get_ed25519_signing_status()
    assert st["signing_configured"] is False
    assert st["signing_public_key_b64"] is None
    assert st["signing_error_code"] == "not_configured"
    assert "LICENSE_SIGNING_PRIVATE_KEY_B64" in (st["signing_warning"] or "")

    # Sync still returns HTTP 200 cleanly without crashing, with signed_policy=None & signing_configured=False
    resp = server_ctx["client"].post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-SIGN-TEST-01", "device_id": "device-sign-test-0001"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["signing_configured"] is False
    assert body["signed_policy"] is None

    # Validate offline lease & entitlement also return None safely
    val = server_ctx["client"].post(
        "/api/v1/validate",
        json={"license_key": "LIC-SIGN-TEST-01", "device_id": "device-sign-test-0001", "app_version": "1.3.3"},
    ).json()
    assert val["offline_lease"] is None


def test_malformed_signing_key_values_are_strictly_rejected(server_ctx, monkeypatch):
    kp = _make_disposable_ed25519_bundle()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    rsa_der_b64 = base64.b64encode(
        rsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    encrypted_ed25519_pem = kp["priv"].private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"disposable-passphrase"),
    ).decode("ascii")

    malformed_cases = [
        ("non_b64_symbols_wrapping_valid_key", "!@#$" + kp["raw_priv_b64"] + "$#@!"),
        ("quoted_key_string", f'"{kp["raw_priv_b64"]}"'),
        ("urlsafe_base64_instead_of_standard", kp["raw_priv_urlsafe_b64"]),
        ("missing_base64_padding", kp["raw_priv_b64"].rstrip("=")),
        ("placeholder_with_underscores_43_alnum", "THIS_IS_A_FAKE_KEY_PLACEHOLDER_DO_NOT_USE_1234567890="),
        ("garbage_text", "not-a-valid-key!!!"),
        ("non_ascii_chars", "éééé" + kp["raw_priv_b64"][4:]),
        ("too_short_16_bytes", base64.b64encode(b"A" * 16).decode("ascii")),
        ("too_short_31_bytes", base64.b64encode(b"A" * 31).decode("ascii")),
        ("wrong_len_33_bytes", base64.b64encode(b"A" * 33).decode("ascii")),
        ("wrong_len_64_bytes", base64.b64encode(b"A" * 64).decode("ascii")),
        ("rsa_pem_wrong_algorithm", rsa_pem),
        ("rsa_der_wrong_algorithm", rsa_der_b64),
        ("corrupted_pem_header", "-----BEGIN PRIVATE KEY-----\nCORRUPT\n-----END PRIVATE KEY-----"),
        ("encrypted_ed25519_pem", encrypted_ed25519_pem),
    ]

    for case_name, bad_val in malformed_cases:
        monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", bad_val)
        assert srv._load_ed25519_private_key() is None, f"Expected rejection for malformed case: {case_name}"
        with pytest.raises(Exception):
            _load_priv_from_b64(bad_val)

        st = srv._get_ed25519_signing_status()
        assert st["signing_configured"] is False, case_name
        assert st["signing_public_key_b64"] is None, case_name
        assert st["signing_error_code"] == "malformed_key", case_name
        assert "malformed" in (st["signing_warning"] or "").lower(), case_name
        assert "LICENSE_SIGNING_PRIVATE_KEY_B64" in (st["signing_warning"] or ""), case_name

    # Verify sync endpoint handles a malformed env var gracefully (no 500 error) and emits unsigned response
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", "!@#$" + kp["raw_priv_b64"] + "$#@!")
    resp = server_ctx["client"].post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-SIGN-TEST-01", "device_id": "device-sign-test-0001"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["signing_configured"] is False
    assert body["signed_policy"] is None
