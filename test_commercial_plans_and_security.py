"""
Comprehensive tests for ANPR Gate Three-Tier Commercial Plans, Signed Entitlements,
Suspend/Reactivate Lifecycle, Rollback, Customer Isolation, and Admin API Security
in `VerificationId/license_server.py`.
"""

import base64
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

os.environ.setdefault("SKIP_INIT_DB_ON_IMPORT", "1")
os.environ.setdefault("DATABASE_URL", "postgresql://mock/test")
os.environ.setdefault("LICENSE_ADMIN_TOKEN", "test-admin-secret")
os.environ.setdefault("ADMIN_USERNAME", "test-admin-user")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")

import license_server as srv
from test_license_server import ADMIN_HDR, FakePostgresDB


def _gen_ed25519_keypair():
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
        priv.public_key(),
    )


@pytest.fixture
def commercial_env(monkeypatch):
    db = FakePostgresDB()
    priv_b64, pub_b64, pub_key = _gen_ed25519_keypair()
    now = datetime.now(timezone.utc)
    for key, dev, lbl in (
        ("CUST-BASIC-001", "DEV-BASIC-AAA111", "Customer Basic Gate"),
        ("CUST-DUAL-002", "DEV-DUAL-BBB222", "Customer Dual Gate"),
        ("CUST-COMP-003", "DEV-COMP-CCC333", "Customer Complete Gate"),
    ):
        db.licenses[key] = {
            "license_key": key,
            "status": "active",
            "device_id": dev,
            "app_version": "1.3.3",
            "last_seen": now,
            "note": lbl,
            "label": lbl,
            "plan": "annual",
            "expires_at": now + timedelta(days=365),
            "has_paid_renewal": True,
            "activated_at": now,
            "trial_days": 180,
            "allow_repeat_trial": False,
        }
    monkeypatch.setenv("ADMIN_USERNAME", "test-admin-user")
    monkeypatch.setenv("ADMIN_PASSWORD", "test-admin-password")
    monkeypatch.setenv("LICENSE_ADMIN_TOKEN", "test-admin-secret")
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY_B64", priv_b64)
    monkeypatch.setenv("ADMIN_API_RATE_LIMIT_MAX", "300")
    monkeypatch.setattr(srv, "ADMIN_TOKEN", "test-admin-secret")
    monkeypatch.setattr(srv, "get_db", db.connect)
    srv._LOGIN_ATTEMPTS.clear()
    srv._ADMIN_API_ATTEMPTS.clear()
    srv.init_db()
    return TestClient(srv.app), db, pub_b64, pub_key


def _verify_envelope(signed_env: dict, pub_key):
    assert signed_env["alg"] == "Ed25519"
    payload = base64.b64decode(signed_env["payload_b64"])
    sig = base64.b64decode(signed_env["signature_b64"])
    pub_key.verify(sig, payload)
    return json.loads(payload.decode("utf-8"))


def test_default_three_commercial_packages_seeded_with_exact_pricing_and_limits(commercial_env):
    client, _db, _pub_b64, _pub_key = commercial_env
    res = client.get("/api/v1/commercial-packages")
    assert res.status_code == 200
    pkgs = {p["tier_key"]: p for p in res.json()["packages"]}
    assert set(pkgs.keys()) == {"basic", "dual_camera", "complete"}

    # Basic — ₹30,000, 1 camera, core features only
    assert pkgs["basic"]["price_inr"] == 30000
    assert pkgs["basic"]["max_cameras"] == 1
    assert pkgs["basic"]["cloud_storage_gb"] == 0
    assert pkgs["basic"]["features"]["ai_vehicle_plate_detection"] is True
    assert pkgs["basic"]["features"]["indian_plate_validation"] is True
    assert pkgs["basic"]["features"]["dual_camera"] is False
    assert pkgs["basic"]["features"]["recorded_clips"] is False
    assert pkgs["basic"]["features"]["auto_daily_excel_export"] is False
    assert pkgs["basic"]["features"]["telegram_notifications_sharing"] is False

    # Dual-Camera — ₹60,000, 2 cameras, clips, repeat visits, notifications
    assert pkgs["dual_camera"]["price_inr"] == 60000
    assert pkgs["dual_camera"]["max_cameras"] == 2
    assert pkgs["dual_camera"]["features"]["dual_camera"] is True
    assert pkgs["dual_camera"]["features"]["entry_exit_matching"] is True
    assert pkgs["dual_camera"]["features"]["recorded_clips"] is True
    assert pkgs["dual_camera"]["features"]["repeat_visit_history"] is True
    assert pkgs["dual_camera"]["features"]["configured_notifications"] is True
    assert pkgs["dual_camera"]["features"]["multi_camera"] is False
    assert pkgs["dual_camera"]["features"]["auto_daily_excel_export"] is False
    assert pkgs["dual_camera"]["features"]["telegram_notifications_sharing"] is False

    # Complete — ₹1,20,000, multi-camera, 2 TB cloud storage, Excel, Telegram, Advanced Engine
    assert pkgs["complete"]["price_inr"] == 120000
    assert pkgs["complete"]["max_cameras"] >= 4
    assert pkgs["complete"]["cloud_storage_gb"] == 2048
    assert pkgs["complete"]["support_days"] == 365
    assert all(pkgs["complete"]["features"].values())


def test_admin_can_configure_commercial_packages_and_bump_assigned_licenses(commercial_env):
    client, db, _pub_b64, _pub_key = commercial_env

    # Assign CUST-BASIC-001 to basic first
    r_assign = client.put(
        "/api/v1/admin/entitlements/CUST-BASIC-001",
        json={"commercial_tier": "basic", "note": "Initial Basic assignment"},
        headers=ADMIN_HDR,
    )
    assert r_assign.status_code == 200
    ver_before = r_assign.json()["entitlement_version"]
    assert ver_before == 2

    # Update Basic package price and offline grace hours
    r_pkg = client.put(
        "/api/v1/admin/commercial-packages/basic",
        json={"price_inr": 35000, "offline_grace_hours": 48.0},
        headers=ADMIN_HDR,
    )
    assert r_pkg.status_code == 200
    body = r_pkg.json()
    assert body["package"]["price_inr"] == 35000
    assert body["package"]["offline_grace_hours"] == 48.0
    assert body["package"]["package_version"] == 2
    assert body["bumped_licenses"] == 1

    # Assigned license version bumped monotonically; unassigned licenses unaffected
    r_ent = client.get("/api/v1/admin/entitlements/CUST-BASIC-001", headers=ADMIN_HDR)
    assert r_ent.json()["entitlement"]["entitlement_version"] == ver_before + 1
    assert r_ent.json()["entitlement"]["effective_limits"]["offline_grace_hours"] == 48.0
    assert any(a["action"] == "commercial_package_updated" for a in db.audit_log)


def test_customer_isolation_overrides_signed_nonce_sync_and_tamper_audit(commercial_env):
    client, db, _pub_b64, pub_key = commercial_env

    # Assign distinct packages & overrides to 3 isolated customers
    r1 = client.put(
        "/api/v1/admin/entitlements/CUST-BASIC-001",
        json={
            "commercial_tier": "basic",
            "feature_overrides": {"recorded_clips": True},  # custom per-customer override
            "limit_overrides": {"offline_grace_hours": 24.0},
            "note": "Basic + clip add-on",
        },
        headers=ADMIN_HDR,
    )
    assert r1.status_code == 200
    assert r1.json()["effective_features"]["recorded_clips"] is True
    assert r1.json()["effective_features"]["dual_camera"] is False
    assert r1.json()["effective_limits"]["max_cameras"] == 1

    r2 = client.put(
        "/api/v1/admin/entitlements/CUST-DUAL-002",
        json={"commercial_tier": "dual_camera", "note": "Dual tier"},
        headers=ADMIN_HDR,
    )
    assert r2.status_code == 200
    assert r2.json()["effective_limits"]["max_cameras"] == 2
    assert r2.json()["effective_features"]["auto_daily_excel_export"] is False

    # Customer 3 remains grandfathered complete (no explicit row)
    r3_sync = client.post(
        "/api/v1/entitlements/sync",
        json={
            "license_key": "CUST-COMP-003",
            "device_id": "DEV-COMP-CCC333",
            "app_version": "1.3.3",
            "nonce": "nonce-comp-999",
        },
        headers={"X-License-Key": "CUST-COMP-003", "X-Device-Id": "DEV-COMP-CCC333"},
    )
    assert r3_sync.status_code == 200
    claims3 = _verify_envelope(r3_sync.json()["signed_entitlement"], pub_key)
    assert claims3["commercial_tier"] == "complete"
    assert claims3["nonce"] == "nonce-comp-999"
    assert claims3["limits"]["cloud_storage_gb"] == 2048

    # Customer 1 syncs with challenge nonce + tamper alert -> audited cleanly
    r1_sync = client.post(
        "/api/v1/entitlements/sync",
        json={
            "license_key": "CUST-BASIC-001",
            "device_id": "DEV-BASIC-AAA111",
            "app_version": "1.3.3",
            "nonce": "nonce-basic-123",
            "applied_version": 2,
            "tamper_alert": "cache_dpapi_unprotect_failed",
        },
        headers={"X-License-Key": "CUST-BASIC-001", "X-Device-Id": "DEV-BASIC-AAA111"},
    )
    assert r1_sync.status_code == 200
    claims1 = _verify_envelope(r1_sync.json()["signed_entitlement"], pub_key)
    assert claims1["commercial_tier"] == "basic"
    assert claims1["nonce"] == "nonce-basic-123"
    assert claims1["features"]["recorded_clips"] is True
    assert claims1["features"]["auto_daily_excel_export"] is False
    assert claims1["limits"]["offline_grace_hours"] == 24.0
    assert any(
        a["license_key"] == "CUST-BASIC-001" and a["action"] == "client_tamper_alert"
        for a in db.audit_log
    )


def test_suspend_reactivate_rollback_and_optimistic_locking(commercial_env):
    client, _db, _pub_b64, _pub_key = commercial_env

    # Assign basic (v2) then upgrade to complete (v3)
    r_v2 = client.put(
        "/api/v1/admin/entitlements/CUST-BASIC-001",
        json={"commercial_tier": "basic", "note": "v2 basic"},
        headers=ADMIN_HDR,
    )
    assert r_v2.status_code == 200

    # Stale expected_version -> 409 conflict
    r_stale = client.put(
        "/api/v1/admin/entitlements/CUST-BASIC-001",
        json={"commercial_tier": "complete", "expected_version": 1},
        headers=ADMIN_HDR,
    )
    assert r_stale.status_code == 409

    r_v3 = client.put(
        "/api/v1/admin/entitlements/CUST-BASIC-001",
        json={"commercial_tier": "complete", "expected_version": 2, "note": "v3 upgrade"},
        headers=ADMIN_HDR,
    )
    assert r_v3.status_code == 200
    assert r_v3.json()["entitlement_version"] == 3

    # Inspect history and rollback to v2 snapshot -> restores 'basic' with strictly HIGHER version v4!
    detail = client.get("/api/v1/admin/entitlements/CUST-BASIC-001", headers=ADMIN_HDR).json()
    snap_v2 = next(h for h in detail["history"] if h["entitlement_version"] == 2)
    r_rb = client.post(
        "/api/v1/admin/entitlements/CUST-BASIC-001/rollback",
        json={"history_id": snap_v2["id"], "note": "Rollback to basic"},
        headers=ADMIN_HDR,
    )
    assert r_rb.status_code == 200
    assert r_rb.json()["commercial_tier"] == "basic"
    assert r_rb.json()["entitlement_version"] == 4

    # Suspend license -> validate & entitlement sync both block cleanly
    r_susp = client.post(
        "/api/v1/admin/suspend",
        params={"license_key": "CUST-BASIC-001", "reason": "Overdue invoice"},
        headers=ADMIN_HDR,
    )
    assert r_susp.status_code == 200
    assert r_susp.json()["status"] == "suspended"

    v_susp = client.post(
        "/api/v1/validate",
        json={"license_key": "CUST-BASIC-001", "device_id": "DEV-BASIC-AAA111", "app_version": "1.3.3"},
    )
    assert v_susp.status_code == 200
    assert v_susp.json()["status"] == "suspended"

    sync_susp = client.post(
        "/api/v1/entitlements/sync",
        json={"license_key": "CUST-BASIC-001", "device_id": "DEV-BASIC-AAA111"},
    )
    assert sync_susp.status_code == 403
    assert "suspended" in sync_susp.json()["detail"].lower()

    # Reactivate -> resumes active with v4 entitlements preserved!
    r_re = client.post("/api/v1/admin/reactivate", params={"license_key": "CUST-BASIC-001"}, headers=ADMIN_HDR)
    assert r_re.status_code == 200
    v_ok = client.post(
        "/api/v1/validate",
        json={"license_key": "CUST-BASIC-001", "device_id": "DEV-BASIC-AAA111", "app_version": "1.3.3"},
    )
    assert v_ok.json()["status"] == "active"
    assert v_ok.json()["entitlements"]["commercial_tier"] == "basic"
    assert v_ok.json()["entitlements"]["entitlement_version"] == 4


def test_security_unauthorized_access_device_mismatch_header_spoof_and_rate_limit(commercial_env, monkeypatch):
    client, _db, _pub_b64, _pub_key = commercial_env

    # Unauthorized admin API access rejected
    assert client.get("/api/v1/admin/commercial-packages").status_code == 401
    assert client.get("/api/v1/admin/entitlements", headers={"X-Admin-Token": "wrong-secret"}).status_code == 403
    assert client.put("/api/v1/admin/entitlements/CUST-BASIC-001", json={"commercial_tier": "complete"}).status_code == 401

    # Wrong device attempting to sync Customer 1's entitlements -> 403
    bad_dev = client.post(
        "/api/v1/entitlements/sync",
        json={"license_key": "CUST-BASIC-001", "device_id": "SPOOFED-DEVICE-999"},
    )
    assert bad_dev.status_code == 403

    # Conflicting identity header vs body -> 403
    spoof_hdr = client.post(
        "/api/v1/entitlements/sync",
        json={"license_key": "CUST-BASIC-001", "device_id": "DEV-BASIC-AAA111"},
        headers={"X-License-Key": "CUST-COMP-003"},
    )
    assert spoof_hdr.status_code == 403

    # Admin API rate limiting triggers HTTP 429 cleanly
    monkeypatch.setenv("ADMIN_API_RATE_LIMIT_MAX", "3")
    srv._ADMIN_API_ATTEMPTS.clear()
    for _ in range(3):
        assert client.get("/api/v1/admin/commercial-packages", headers=ADMIN_HDR).status_code == 200
    blocked = client.get("/api/v1/admin/commercial-packages", headers=ADMIN_HDR)
    assert blocked.status_code == 429


def test_admin_dashboard_html_contains_commercial_plans_and_suspend_ui():
    html_text = (Path(__file__).resolve().parent / "admin_ui" / "dashboard.html").read_text(encoding="utf-8")
    for marker in (
        "tab-commercial-plans-btn",
        "panel-commercial-plans",
        "cp-packages-container",
        "cp-save-license-btn",
        "manage-entitlements",
        'data-lic-action="suspend"',
        "/api/v1/admin/commercial-packages",
        "/api/v1/admin/entitlements/",
    ):
        assert marker in html_text, f"Missing expected dashboard marker: {marker}"


def test_security_tamper_report_endpoint_audit_suspend_revoke_and_spoof_rejection(commercial_env, monkeypatch):
    client, db, _pub_b64, _pub_key = commercial_env
    srv._TAMPER_REPORT_ATTEMPTS.clear()

    # 1. Spoofed device_id rejected (403) — cannot trigger tamper revocation on another customer's key!
    spoof = client.post(
        "/api/v1/security/tamper-report",
        json={
            "license_key": "CUST-BASIC-001",
            "device_id": "WRONG-ATTACKER-DEV",
            "tamper_type": "binary_modified",
            "detail": "Spoof attempt",
        },
    )
    assert spoof.status_code == 403
    assert db.licenses["CUST-BASIC-001"]["status"] == "active"

    # 2. Default TAMPER_AUTO_ACTION='audit' records audit + Admin Panel tamper alert without revoking
    monkeypatch.setenv("TAMPER_AUTO_ACTION", "audit")
    r_aud = client.post(
        "/api/v1/security/tamper-report",
        json={
            "license_key": "CUST-BASIC-001",
            "device_id": "DEV-BASIC-AAA111",
            "app_version": "1.3.3",
            "tamper_type": "config_hmac_mismatch",
            "detail": "Manual JSON edit detected on local_settings.json",
        },
        headers={"X-License-Key": "CUST-BASIC-001", "X-Device-Id": "DEV-BASIC-AAA111"},
    )
    assert r_aud.status_code == 200
    assert r_aud.json()["server_action"] == "audit"
    assert r_aud.json()["license_status"] == "active"
    assert any(a["action"] == "client_tamper_detected" for a in db.audit_log)
    det = client.get("/api/v1/admin/entitlements/CUST-BASIC-001", headers=ADMIN_HDR).json()
    assert "config_hmac_mismatch" in det["entitlement"]["last_tamper_alert"]

    # 3. TAMPER_AUTO_ACTION='suspend' suspends license server-side automatically
    monkeypatch.setenv("TAMPER_AUTO_ACTION", "suspend")
    r_susp = client.post(
        "/api/v1/security/tamper-report",
        json={
            "license_key": "CUST-DUAL-002",
            "device_id": "DEV-DUAL-BBB222",
            "tamper_type": "license_hook_patched",
            "detail": "verify_license bytecode mismatch",
        },
    )
    assert r_susp.status_code == 200
    assert r_susp.json()["server_action"] == "suspended"
    assert r_susp.json()["license_status"] == "suspended"
    assert db.licenses["CUST-DUAL-002"]["status"] == "suspended"

    # 4. TAMPER_AUTO_ACTION='revoke' revokes license server-side immediately
    monkeypatch.setenv("TAMPER_AUTO_ACTION", "revoke")
    r_rev = client.post(
        "/api/v1/security/tamper-report",
        json={
            "license_key": "CUST-COMP-003",
            "device_id": "DEV-COMP-CCC333",
            "tamper_type": "binary_integrity_failed",
            "detail": "ANPR_GateSystem.exe SHA-256 mismatch",
        },
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["server_action"] == "revoked"
    assert r_rev.json()["license_status"] == "revoked"
    assert db.licenses["CUST-COMP-003"]["status"] == "revoked"
