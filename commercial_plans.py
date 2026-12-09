"""
Canonical Commercial Plans & Feature Entitlements Catalog
=========================================================
Authoritative, zero-dependency definition of ANPR Gate's three commercial packages,
feature entitlement keys, configurable limits, validation helpers, and deterministic
hashing — mirrored identically between VerificationId and ANPR Gate.

Commercial Packages:
  1. basic       — Basic Package        (₹30,000, 1 camera, core detection & snapshots)
  2. dual_camera — Dual-Camera Package  (₹60,000, 2 cameras, clips, matching, alerts)
  3. complete    — Complete Package     (₹1,20,000, multi-camera, vault, analytics,
                                         daily Excel, Telegram sharing, 2 TB cloud)
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

ENTITLEMENT_SCHEMA_VERSION = 1

VALID_COMMERCIAL_TIERS: Tuple[str, ...] = ("basic", "dual_camera", "complete")

VALID_PROCESSING_PROFILES: Tuple[str, ...] = (
    "ULTRA SUPERFAST REALTIME ACCURACY",
    "ULTRA FAST REALTIME",
    "REAL TIME",
    "ULTRA FAST",
    "FAST",
    "BALANCED",
    "OPTIMIZED",
    "ACCURACY",
    "ULTRA FAST AIR",
    "HYBRID (LPRNET + EASYOCR FALLBACK)",
    "LPRNET (FASTEST REAL-TIME)",
    "EASYOCR",
)


def _feat(key: str, label: str, min_tier: str, description: str) -> Dict[str, str]:
    return {
        "key": key,
        "label": label,
        "min_tier": min_tier,
        "description": description,
    }


FEATURE_CATALOG: List[Dict[str, str]] = [
    # --- Basic Package (₹30,000) ---
    _feat("single_camera", "Single-Camera Monitoring", "basic", "Live ANPR monitoring on 1 camera channel."),
    _feat("ai_vehicle_plate_detection", "AI Vehicle & Plate Detection", "basic", "ONNX YOLO vehicle and number-plate detection with OCR."),
    _feat("indian_plate_validation", "Indian Plate Format Validation", "basic", "Indian registration format validation (Standard, BH, Vintage, Diplomatic, Temp)."),
    _feat("basic_entry_exit_records", "Basic Entry / Exit Records", "basic", "Core gate movement logging (IN/OUT/UNRESOLVED)."),
    _feat("snapshots_basic_history", "Vehicle Snapshots & Basic History", "basic", "Vehicle/plate snapshot persistence and basic event history table."),
    _feat("basic_admin_licensing", "Basic Admin & Device-Bound Licensing", "basic", "RBAC account administration and device-bound license activation."),

    # --- Dual-Camera Package (₹60,000) ---
    _feat("dual_camera", "Two-Camera Monitoring", "dual_camera", "Simultaneous dual-camera IN/OUT gate monitoring (up to 2 cameras)."),
    _feat("entry_exit_matching", "Entry / Exit Movement Matching", "dual_camera", "Automated IN/OUT passage pairing and dwell-time calculation."),
    _feat("recorded_clips", "Recorded Video Clips", "dual_camera", "Event-triggered MP4 clip recording and playback archive."),
    _feat("searchable_evidence", "Searchable Evidence & Filters", "dual_camera", "Multi-criteria search across recorded clips, events, cameras, confidence, and date ranges."),
    _feat("repeat_visit_history", "Repeat-Visit Vehicle History", "dual_camera", "Per-vehicle visit frequency, last-seen status, and Vehicle Registry directory."),
    _feat("live_dashboard_filters", "Live Dashboard & Movement Filters", "dual_camera", "Live movement feed filters, dwell filters, and filtered management."),
    _feat("configured_notifications", "Configured Notifications", "dual_camera", "Outbound movement alert notifications (ntfy.sh and configured webhook/push alerts)."),

    # --- Complete Package (₹1,20,000) ---
    _feat("multi_camera", "Multi-Camera Monitoring", "complete", "Multi-camera expansion beyond 2 cameras (governed by max_cameras limit)."),
    _feat("digital_evidence_vault", "Complete Digital Evidence Vault", "complete", "Full evidence vault retention, filtered evidence operations, and audit trails."),
    _feat("advanced_analytics", "Advanced Command Centre & Analytics", "complete", "Executive analytics dashboards, occupancy, traffic charts, top plates, and CSV/PDF reports."),
    _feat("auto_daily_excel_export", "Automatic Daily Excel Reports (.xlsx)", "complete", "Scheduled daily IST Excel (.xlsx) reporting and on-demand Excel export."),
    _feat("telegram_notifications_sharing", "Telegram Notifications & Evidence Sharing", "complete", "Telegram Bot alerts, subscriber management, and automated Telegram MP4 clip delivery."),
    _feat("advanced_system_engine_controls", "Advanced System / Engine Controls", "complete", "Night Mode tuning, Second-Look Recovery, Backlog Ceilings, Auto Clip Detection, and AIR tuning."),
    _feat("priority_deployment_support", "Pro Deployment & First-Year Support", "complete", "Professional deployment assistance and 1st-year software support entitlement."),
    _feat("cloud_evidence_storage", "Cloud Evidence Storage (Up to 2 TB / Yr 1)", "complete", "Cloud evidence backup/storage entitlement (default 2048 GB / 2 TB for first year)."),
]

FEATURES_BY_KEY: Dict[str, Dict[str, str]] = {f["key"]: f for f in FEATURE_CATALOG}
ALL_FEATURE_KEYS: Tuple[str, ...] = tuple(f["key"] for f in FEATURE_CATALOG)


def _tier_feature_map(tier: str) -> Dict[str, bool]:
    rank = {"basic": 1, "dual_camera": 2, "complete": 3}[tier]
    tier_rank = {"basic": 1, "dual_camera": 2, "complete": 3}
    return {f["key"]: (tier_rank[f["min_tier"]] <= rank) for f in FEATURE_CATALOG}


DEFAULT_COMMERCIAL_PACKAGES: Dict[str, Dict[str, Any]] = {
    "basic": {
        "tier_key": "basic",
        "label": "Basic Package",
        "description": (
            "Single-camera AI vehicle detection, number-plate recognition, Indian registration validation, "
            "basic entry/exit records, vehicle snapshots, basic history, and device-bound licensing."
        ),
        "price_inr": 30000,
        "validity_days": 365,
        "support_days": 365,
        "max_cameras": 1,
        "cloud_storage_gb": 0,
        "local_clip_storage_limit_mb": 1024,
        "offline_grace_hours": 72.0,
        "allowed_profiles": [],  # empty = all profiles allowed unless restricted by admin
        "features": _tier_feature_map("basic"),
        "active": True,
        "sort_order": 10,
    },
    "dual_camera": {
        "tier_key": "dual_camera",
        "label": "Dual-Camera Package",
        "description": (
            "Everything in Basic plus two-camera monitoring, entry/exit movement matching, recorded clips, "
            "searchable evidence, repeat-visit history, live dashboard filters, and configured notifications."
        ),
        "price_inr": 60000,
        "validity_days": 365,
        "support_days": 365,
        "max_cameras": 2,
        "cloud_storage_gb": 0,
        "local_clip_storage_limit_mb": 4096,
        "offline_grace_hours": 72.0,
        "allowed_profiles": [],
        "features": _tier_feature_map("dual_camera"),
        "active": True,
        "sort_order": 20,
    },
    "complete": {
        "tier_key": "complete",
        "label": "Complete Package",
        "description": (
            "Everything in Dual-Camera plus multi-camera monitoring, Complete Digital Evidence Vault, "
            "Advanced Command Centre & analytics, automatic daily Excel reports, Telegram notifications "
            "& evidence sharing, advanced System/Engine controls, professional deployment & 1st-year support, "
            "and up to 2 TB cloud evidence storage for the first year."
        ),
        "price_inr": 120000,
        "validity_days": 365,
        "support_days": 365,
        "max_cameras": 8,
        "cloud_storage_gb": 2048,
        "local_clip_storage_limit_mb": 51200,
        "offline_grace_hours": 72.0,
        "allowed_profiles": [],
        "features": _tier_feature_map("complete"),
        "active": True,
        "sort_order": 30,
    },
}


def normalize_tier_key(raw: Optional[str], *, allow_none: bool = False) -> Optional[str]:
    if raw is None or not str(raw).strip():
        return None if allow_none else "complete"
    cleaned = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
    if cleaned in VALID_COMMERCIAL_TIERS:
        return cleaned
    raise ValueError(f"Invalid commercial tier {raw!r}; expected one of {VALID_COMMERCIAL_TIERS}.")


def validate_features_map(raw: Any, *, partial: bool = False) -> Dict[str, bool]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("features must be a JSON object mapping feature keys to booleans.")
    out: Dict[str, bool] = {}
    for k, v in sorted(raw.items()):
        if k not in FEATURES_BY_KEY:
            raise ValueError(f"Unknown commercial feature entitlement key: {k!r}")
        if v is None and partial:
            continue
        if not isinstance(v, bool):
            raise ValueError(f"Feature '{k}' must be a boolean, got {v!r}")
        out[k] = v
    return out


def validate_allowed_profiles(raw: Any) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("allowed_profiles must be a list of valid processing profile names.")
    seen: List[str] = []
    valid_map = {p.lower(): p for p in VALID_PROCESSING_PROFILES}
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"Profile entry must be a string, got {item!r}")
        norm = valid_map.get(item.strip().lower())
        if norm is None:
            raise ValueError(f"Unknown processing profile {item!r}.")
        if norm not in seen:
            seen.append(norm)
    return seen


def validate_limit_overrides(raw: Any) -> Dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("limit_overrides must be a JSON object.")
    out: Dict[str, Any] = {}
    allowed_limit_keys = {
        "max_cameras",
        "cloud_storage_gb",
        "local_clip_storage_limit_mb",
        "offline_grace_hours",
        "allowed_profiles",
        "support_days",
    }
    for k, v in raw.items():
        if k not in allowed_limit_keys:
            raise ValueError(f"Unknown limit override key: {k!r}")
        if v is None:
            continue
        if k == "max_cameras":
            if isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 64:
                raise ValueError("max_cameras must be an integer between 1 and 64.")
            out[k] = int(v)
        elif k == "cloud_storage_gb":
            if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 102400:
                raise ValueError("cloud_storage_gb must be an integer between 0 and 102400.")
            out[k] = int(v)
        elif k == "local_clip_storage_limit_mb":
            if isinstance(v, bool) or not isinstance(v, int) or v < 50 or v > 2000000:
                raise ValueError("local_clip_storage_limit_mb must be between 50 and 2000000 MB.")
            out[k] = int(v)
        elif k == "offline_grace_hours":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or float(v) < 0.0 or float(v) > 720.0:
                raise ValueError("offline_grace_hours must be between 0 and 720 hours.")
            out[k] = round(float(v), 2)
        elif k == "support_days":
            if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 3650:
                raise ValueError("support_days must be between 0 and 3650.")
            out[k] = int(v)
        elif k == "allowed_profiles":
            out[k] = validate_allowed_profiles(v)
    return out


def resolve_effective_entitlements(
    package_def: Dict[str, Any],
    *,
    feature_overrides: Optional[Dict[str, bool]] = None,
    limit_overrides: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Merge a commercial package definition with per-license feature & limit overrides
    into the authoritative effective entitlement payload.
    """
    tier_key = normalize_tier_key(package_def.get("tier_key") or "complete") or "complete"
    base_features = _tier_feature_map(tier_key)
    pkg_features = package_def.get("features") if isinstance(package_def.get("features"), dict) else {}
    for k, v in pkg_features.items():
        if k in FEATURES_BY_KEY and isinstance(v, bool):
            base_features[k] = v

    clean_feat_ov = validate_features_map(feature_overrides or {}, partial=True)
    effective_features = dict(base_features)
    effective_features.update(clean_feat_ov)

    clean_lim_ov = validate_limit_overrides(limit_overrides or {})
    max_cams = int(clean_lim_ov.get("max_cameras", package_def.get("max_cameras", 1)))
    cloud_gb = int(clean_lim_ov.get("cloud_storage_gb", package_def.get("cloud_storage_gb", 0)))
    local_mb = int(clean_lim_ov.get("local_clip_storage_limit_mb", package_def.get("local_clip_storage_limit_mb", 2048)))
    grace_h = round(float(clean_lim_ov.get("offline_grace_hours", package_def.get("offline_grace_hours", 72.0))), 2)
    support_d = int(clean_lim_ov.get("support_days", package_def.get("support_days", 365)))
    allowed_profs = (
        clean_lim_ov["allowed_profiles"]
        if "allowed_profiles" in clean_lim_ov
        else validate_allowed_profiles(package_def.get("allowed_profiles") or [])
    )

    # Keep camera feature flags coherent with effective max_cameras
    if max_cams < 2:
        effective_features["dual_camera"] = False
        effective_features["multi_camera"] = False
    elif max_cams == 2:
        effective_features["multi_camera"] = False

    if cloud_gb <= 0:
        effective_features["cloud_evidence_storage"] = False

    return {
        "commercial_tier": tier_key,
        "tier_label": str(package_def.get("label") or DEFAULT_COMMERCIAL_PACKAGES[tier_key]["label"]),
        "price_inr": int(package_def.get("price_inr") or DEFAULT_COMMERCIAL_PACKAGES[tier_key]["price_inr"]),
        "features": {k: bool(effective_features.get(k, False)) for k in ALL_FEATURE_KEYS},
        "limits": {
            "max_cameras": max_cams,
            "cloud_storage_gb": cloud_gb,
            "local_clip_storage_limit_mb": local_mb,
            "offline_grace_hours": grace_h,
            "support_days": support_d,
            "allowed_profiles": allowed_profs,
        },
    }


def canonical_entitlement_json(effective: Dict[str, Any]) -> str:
    core = {
        "commercial_tier": effective.get("commercial_tier"),
        "features": effective.get("features") or {},
        "limits": effective.get("limits") or {},
    }
    return json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entitlement_sha256(effective: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_entitlement_json(effective).encode("utf-8")).hexdigest()


def export_commercial_catalog_for_ui() -> Dict[str, Any]:
    return {
        "schema_version": ENTITLEMENT_SCHEMA_VERSION,
        "tiers": list(VALID_COMMERCIAL_TIERS),
        "features": list(FEATURE_CATALOG),
        "processing_profiles": list(VALID_PROCESSING_PROFILES),
        "default_packages": DEFAULT_COMMERCIAL_PACKAGES,
    }
