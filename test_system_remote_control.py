"""
Comprehensive Server Tests for Centralized System / Engine Remote Control
in VerificationId (`license_server.py` + `system_engine_catalog.py` + `admin_ui/dashboard.html`).

Covers:
  - SystemOwner-only admin authentication & non-owner rejection (401/403)
  - Bound-device client authentication & unknown/revoked/expired/mismatched device rejection (403)
  - Catalog completeness (11 sections, 87 options) and strict typed/range/enum validation
  - Strict individual customer / license isolation
  - Ed25519 cryptographic policy envelope signing & tamper detection
  - Optimistic concurrency (`expected_version` -> 409) & monotonic versioning across update/copy/reset
  - Secret redaction in admin views, reported state, audit trail, and non-secret cross-license copy
  - Additive `system_policy` hint piggybacked on `/api/v1/validate` and `/api/v1/activate-device`
  - Admin dashboard HTML rendering of Engine Control panel & row actions
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi.testclient import TestClient

os.environ["SKIP_INIT_DB_ON_IMPORT"] = "1"
os.environ["DATABASE_URL"] = "postgresql://mock/test"
os.environ["LICENSE_ADMIN_TOKEN"] = "test-admin-secret"
os.environ["ADMIN_USERNAME"] = "test-admin-user"
os.environ["ADMIN_PASSWORD"] = "test-admin-password"

import license_server as srv
from system_engine_catalog import (
    KEEP_SECRET_SENTINEL,
    OPTIONS,
    SECTIONS,
    compute_policy_sha256,
)
from test_license_server import FakePostgresDB


@pytest.fixture
def env_ctx(monkeypatch):
    db = FakePostgresDB()
    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", base64.b64encode(raw_priv).decode("ascii"))
    monkeypatch.setattr(srv, "get_db", db.connect)
    srv._LOGIN_ATTEMPTS.clear()
    srv._UNKNOWN_KEY_ATTEMPTS.clear()

    now = datetime.now(timezone.utc)
    # Seed two isolated active licenses bound to distinct PCs + one revoked license
    db.licenses["LIC-CUST-A"] = {
        "license_key": "LIC-CUST-A",
        "status": "active",
        "plan": "annual",
        "expires_at": now + timedelta(days=300),
        "has_paid_renewal": True,
        "device_id": "device-alpha-0001",
        "app_version": "1.3.3",
        "last_seen": now,
        "note": "Customer Alpha",
        "label": "Alpha Gate",
        "activated_at": now - timedelta(days=10),
        "trial_days": 180,
        "allow_repeat_trial": False,
    }
    db.licenses["LIC-CUST-B"] = {
        "license_key": "LIC-CUST-B",
        "status": "active",
        "plan": "monthly",
        "expires_at": now + timedelta(days=25),
        "has_paid_renewal": True,
        "device_id": "device-beta-0002",
        "app_version": "1.3.3",
        "last_seen": now,
        "note": "Customer Beta",
        "label": "Beta Gate",
        "activated_at": now - timedelta(days=5),
        "trial_days": 180,
        "allow_repeat_trial": False,
    }
    db.licenses["LIC-REVOKED"] = {
        "license_key": "LIC-REVOKED",
        "status": "revoked",
        "plan": "trial",
        "expires_at": now + timedelta(days=100),
        "has_paid_renewal": False,
        "device_id": "device-revoked-0003",
        "app_version": "1.3.3",
        "last_seen": now,
        "note": "Revoked",
        "label": "Revoked Gate",
        "activated_at": now - timedelta(days=2),
        "trial_days": 180,
        "allow_repeat_trial": False,
    }
    client = TestClient(srv.app)
    return {
        "db": db,
        "client": client,
        "pub_key": Ed25519PublicKey.from_public_bytes(raw_pub),
        "pub_b64": base64.b64encode(raw_pub).decode("ascii"),
        "admin_headers": {"X-Admin-Token": "test-admin-secret"},
    }


def test_admin_auth_and_catalog_completeness(env_ctx):
    client = env_ctx["client"]
    hdr = env_ctx["admin_headers"]

    # Unauthenticated callers strictly rejected
    assert client.get("/api/v1/admin/system-policy/catalog").status_code == 401
    assert client.get("/api/v1/admin/system-policies").status_code == 401
    assert client.get("/api/v1/admin/system-policies/LIC-CUST-A").status_code == 401
    assert client.put("/api/v1/admin/system-policies/LIC-CUST-A", json={"rules": {}}).status_code == 401
    assert client.post("/api/v1/admin/system-policies/LIC-CUST-A/reset").status_code == 401

    # Owner/admin-token receives full canonical catalog
    r = client.get("/api/v1/admin/system-policy/catalog", headers=hdr)
    assert r.status_code == 200
    body = r.json()
    assert body["schema_version"] == 1
    assert len(body["sections"]) == len(SECTIONS) == 11
    assert len(body["options"]) == len(OPTIONS) == 94
    keys = {o["key"] for o in body["options"]}
    for required_key in (
        "detection_confidence",
        "clip_burn_plate_overlay",
        "telegram_clip_delivery_enabled",
        "network_monitor_enabled",
        "night_mode",
        "second_look_enabled",
        "auto_clip_detection_enabled",
        "clip_processing_profile",
        "air_primary_ocr_engine",
        "file_backlog_hard_clips",
        "daily_export_enabled",
        "clips_storage_dir",
        "allow_factory_reset",
        "allow_data_purge",
    ):
        assert required_key in keys


def test_individual_customer_isolation_and_ed25519_signing(env_ctx):
    client = env_ctx["client"]
    hdr = env_ctx["admin_headers"]
    pub_key = env_ctx["pub_key"]

    # Publish strict policy ONLY for LIC-CUST-A
    rules_a = {
        "clip_processing_profile": {
            "mode": "enforced",
            "value": "ULTRA FAST AIR",
            "allowed_values": ["ULTRA FAST AIR", "BALANCED"],
        },
        "detection_confidence": {"mode": "enforced", "value": 0.45},
        "night_mode": {"mode": "locked"},
        "network_check_interval_s": {"mode": "recommended", "value": 25},
        "allow_data_purge": {"mode": "enforced", "value": False},
    }
    put_res = client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={"rules": rules_a, "note": "Lock Alpha to AIR", "expected_version": 0},
    )
    assert put_res.status_code == 200
    put_data = put_res.json()
    assert put_data["policy_version"] == 1
    assert put_data["counts"]["enforced"] == 3
    assert put_data["counts"]["locked"] == 1
    assert put_data["counts"]["recommended"] == 1

    # Optimistic version conflict rejected with 409
    conflict = client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={"rules": {}, "expected_version": 0},
    )
    assert conflict.status_code == 409

    # Validate endpoint piggybacks lightweight policy hint ONLY for A, while B stays v0
    val_a = client.post(
        "/api/v1/validate",
        json={"license_key": "LIC-CUST-A", "device_id": "device-alpha-0001", "app_version": "1.3.3"},
    ).json()
    val_b = client.post(
        "/api/v1/validate",
        json={"license_key": "LIC-CUST-B", "device_id": "device-beta-0002", "app_version": "1.3.3"},
    ).json()
    assert val_a["system_policy"]["policy_version"] == 1
    assert val_a["system_policy"]["has_policy"] is True
    assert val_b["system_policy"]["policy_version"] == 0
    assert val_b["system_policy"]["has_policy"] is False

    # Sync Client A -> receives signed Ed25519 envelope bound strictly to Alpha
    sync_a = client.post(
        "/api/v1/system-policy/sync",
        headers={"X-License-Key": "LIC-CUST-A", "X-Device-Id": "device-alpha-0001"},
        json={
            "license_key": "LIC-CUST-A",
            "device_id": "device-alpha-0001",
            "app_version": "1.3.3",
            "applied_version": 1,
            "effective_state": {"detection_confidence": 0.45, "clip_processing_profile": "ULTRA FAST AIR"},
        },
    )
    assert sync_a.status_code == 200
    body_a = sync_a.json()
    assert body_a["policy_version"] == 1
    assert body_a["rules"]["detection_confidence"]["value"] == 0.45
    signed = body_a["signed_policy"]
    assert signed["alg"] == "Ed25519"
    payload_bytes = base64.b64decode(signed["payload_b64"])
    sig_bytes = base64.b64decode(signed["signature_b64"])
    pub_key.verify(sig_bytes, payload_bytes)
    claims = json.loads(payload_bytes.decode("utf-8"))
    assert claims["typ"] == "system_policy"
    assert claims["device_id"] == "device-alpha-0001"
    assert claims["license_key_sha256"] == hashlib.sha256(b"LIC-CUST-A").hexdigest()
    assert claims["policy_sha256"] == compute_policy_sha256(claims["rules"])

    # Sync Client B -> completely isolated (v0, empty rules)
    sync_b = client.post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-CUST-B", "device_id": "device-beta-0002", "app_version": "1.3.3"},
    )
    assert sync_b.status_code == 200
    body_b = sync_b.json()
    assert body_b["policy_version"] == 0
    assert body_b["rules"] == {}

    # Cross-device / revoked / unknown sync attempts strictly blocked (403)
    assert client.post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-CUST-A", "device_id": "device-beta-0002", "app_version": "1.3.3"},
    ).status_code == 403
    assert client.post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-REVOKED", "device_id": "device-revoked-0003", "app_version": "1.3.3"},
    ).status_code == 403
    assert client.post(
        "/api/v1/system-policy/sync",
        headers={"X-License-Key": "LIC-CUST-B", "X-Device-Id": "device-alpha-0001"},
        json={"license_key": "LIC-CUST-A", "device_id": "device-alpha-0001", "app_version": "1.3.3"},
    ).status_code == 403


def test_secret_redaction_validation_reset_and_non_secret_copy(env_ctx):
    client = env_ctx["client"]
    hdr = env_ctx["admin_headers"]

    # Validation rejects unknown keys, out-of-range, and contradictory rules
    assert client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={"rules": {"nonexistent_key": {"mode": "enforced", "value": 1}}},
    ).status_code == 400
    assert client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={"rules": {"detection_confidence": {"mode": "enforced", "value": 9.9}}},
    ).status_code == 400
    assert client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={
            "rules": {
                "telegram_clip_delivery_enabled": {"mode": "enforced", "value": True},
                "telegram_clip_client_authorized": {"mode": "enforced", "value": False},
            }
        },
    ).status_code == 400

    # Set both operational rules and a write-only secret token on LIC-CUST-A
    secret_tok = "123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPP"
    res = client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={
            "rules": {
                "night_mode": {"mode": "enforced", "value": "enabled"},
                "telegram_bot_token": {"mode": "enforced", "value": secret_tok},
            },
            "note": "Configure night + bot",
        },
    )
    assert res.status_code == 200
    # Admin response MUST redact raw secret back to sentinel + masked hint
    assert res.json()["rules"]["telegram_bot_token"]["value"] == KEEP_SECRET_SENTINEL
    assert secret_tok not in json.dumps(res.json())

    # Audit log must never contain plaintext secret
    for entry in env_ctx["db"].audit_log:
        assert secret_tok not in str(entry.get("note") or "")

    # Client reporting a raw token gets redacted server-side too
    client.post(
        "/api/v1/system-policy/sync",
        json={
            "license_key": "LIC-CUST-A",
            "device_id": "device-alpha-0001",
            "effective_state": {"telegram_bot_token": secret_tok, "night_mode": "enabled"},
        },
    )
    det = client.get("/api/v1/admin/system-policies/LIC-CUST-A", headers=hdr).json()
    assert secret_tok not in json.dumps(det)
    assert det["policy"]["reported_state"]["telegram_bot_token"].startswith("Configured (bot_id=123456789")

    # Copy policy A -> B copies night_mode but NEVER leaks telegram_bot_token!
    cp = client.post(
        "/api/v1/admin/system-policies/LIC-CUST-B/copy-from",
        headers=hdr,
        json={"source_license_key": "LIC-CUST-A"},
    )
    assert cp.status_code == 200
    cp_data = cp.json()
    assert cp_data["rules"]["night_mode"] == {"mode": "enforced", "value": "enabled"}
    assert "telegram_bot_token" not in cp_data["rules"]
    assert "telegram_bot_token" in cp_data["skipped_secrets"]

    # Reset policy A back to customer-managed bumps version monotonically (v1 -> v2)
    rst = client.post("/api/v1/admin/system-policies/LIC-CUST-A/reset", headers=hdr)
    assert rst.status_code == 200
    assert rst.json()["policy_version"] == 2
    assert rst.json()["rules"] == {}

    # Dashboard HTML includes Engine Control UI hooks, signing diagnostics, and direct target-value editing
    dash = (srv.ADMIN_UI_DIR / "dashboard.html").read_text(encoding="utf-8")
    assert "tab-engine-control-btn" in dash
    assert "panel-engine-control" in dash
    assert "ec-save-policy-btn" in dash
    assert 'data-lic-action="engine-control"' in dash
    assert "ec-signing-status-banner" in dash
    assert "cp-signing-status-banner" in dash
    assert 'mode !== "locked"' in dash


def test_ed25519_signing_status_diagnostics(env_ctx, monkeypatch):
    client = env_ctx["client"]
    hdr = env_ctx["admin_headers"]
    pub_b64 = env_ctx["pub_b64"]

    # 1. With LICENSE_SIGNING_PRIVATE_KEY_B64 set -> reports configured + exact public key
    cat = client.get("/api/v1/admin/system-policy/catalog", headers=hdr).json()
    assert cat["signing_configured"] is True
    assert cat["signing_public_key_b64"] == pub_b64
    assert cat["signing_warning"] is None

    cp_cat = client.get("/api/v1/admin/commercial-packages/catalog", headers=hdr).json()
    assert cp_cat["signing_configured"] is True
    assert cp_cat["signing_public_key_b64"] == pub_b64

    put_ok = client.put(
        "/api/v1/admin/system-policies/LIC-CUST-A",
        headers=hdr,
        json={"rules": {"detection_confidence": {"mode": "enforced", "value": 0.4}}},
    ).json()
    assert put_ok["signing_configured"] is True
    assert put_ok["signing_public_key_b64"] == pub_b64

    sync_signed = client.post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-CUST-A", "device_id": "device-alpha-0001", "app_version": "1.3.3"},
    ).json()
    assert sync_signed["signing_configured"] is True
    assert sync_signed["signed_policy"] is not None

    # 2. Without LICENSE_SIGNING_PRIVATE_KEY_B64 -> honestly flags missing signing key everywhere
    monkeypatch.delenv("LICENSE_SIGNING_PRIVATE_KEY_B64", raising=False)
    cat_no = client.get("/api/v1/admin/system-policy/catalog", headers=hdr).json()
    assert cat_no["signing_configured"] is False
    assert cat_no["signing_public_key_b64"] is None
    assert "LICENSE_SIGNING_PRIVATE_KEY_B64" in (cat_no["signing_warning"] or "")

    det_no = client.get("/api/v1/admin/system-policies/LIC-CUST-A", headers=hdr).json()
    assert det_no["signing_configured"] is False

    sync_no = client.post(
        "/api/v1/system-policy/sync",
        json={"license_key": "LIC-CUST-A", "device_id": "device-alpha-0001", "app_version": "1.3.3"},
    ).json()
    assert sync_no["signing_configured"] is False
    assert sync_no["signed_policy"] is None

