"""
Canonical System / Engine Remote Control Policy Catalog
=======================================================
Authoritative, zero-dependency schema defining every remotely manageable
System / Engine option in ANPR Gate, mirrored identically between the
VerificationId license server and the ANPR Gate desktop client.

Policy rule modes per option:
  - "customer_managed": Customer controls value locally (optional `allowed_values` restriction).
  - "recommended":      Server pushes `value` when `policy_version` advances; customer may edit locally afterward.
  - "enforced":         Server pushes `value` AND locks the option locally (cannot edit or bypass via Factory Reset).
  - "locked":           Client retains its current local value AND locks the option so customer cannot modify it.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = 1

VALID_POLICY_MODES: Tuple[str, ...] = (
    "customer_managed",
    "recommended",
    "enforced",
    "locked",
)

KEEP_SECRET_SENTINEL = "__KEEP_EXISTING_SECRET__"

VALID_CLIP_PROCESSING_PROFILES: Tuple[str, ...] = (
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

VALID_AUTO_CLIP_HISTORY_DAYS: Tuple[int, ...] = (1, 2, 3, 7, 15, 30, 45, 60, 75, 90)
VALID_AIR_PRIMARY_OCR_ENGINES: Tuple[str, ...] = ("awiros_preferred", "awiros_only", "existing_plate_ocr")
VALID_AIR_OVERLOAD_MODES: Tuple[str, ...] = ("spill_and_alert", "strict_preserve", "conservative_throttle")

_HHMM_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")

SECTIONS: List[Dict[str, str]] = [
    {
        "key": "pipeline_notifications",
        "title": "Live Pipeline & Mobile Dispatch",
        "description": "Detection threshold, cooldowns, entry/exit strategy, clip recording mode, and Telegram / ntfy.sh alert channels.",
    },
    {
        "key": "telegram_clip_delivery",
        "title": "Telegram Clip Delivery & Safe Local Cleanup",
        "description": "Automated MP4 clip dispatch to Telegram, client authorization gate, retention grace period, storage ceiling, and dedicated clip bot.",
    },
    {
        "key": "network_monitor",
        "title": "Network Monitoring & Offline Queue",
        "description": "Connectivity polling intervals, offline warning reappear cadence, and persistent notification queue capacity.",
    },
    {
        "key": "night_mode",
        "title": "Night Mode & Low-Light Vision",
        "description": "Scheduled/Auto/Enabled/Disabled night vision mode, IST schedule window, intensity preset, and image enhancement parameters.",
    },
    {
        "key": "second_look",
        "title": "Async Second-Look Recovery Worker",
        "description": "Background low-light/missed-plate recovery worker timing, queue ceiling, ROI budget, and stale frame TTL.",
    },
    {
        "key": "auto_clip_detection",
        "title": "Automatic Clip Detection & History",
        "description": "Automatic categorization of IN, OUT, and unrecognized clips within the configured historical day range.",
    },
    {
        "key": "clip_profile",
        "title": "Clip Processing Performance Profile",
        "description": "Active processing profile (all 12 modes), frame strides, OCR crop budget, UFRT/USRA frame voting, and strict filtering flags.",
    },
    {
        "key": "ultra_fast_air",
        "title": "ULTRA FAST AIR Engine Tuning",
        "description": "Primary/secondary OCR routing, micro-batching, candidate quality thresholds, fallback cadences, overload handling, and VRAM guard.",
    },
    {
        "key": "file_backlog",
        "title": "Uploaded Video Backlog & 3-Tier Ceiling",
        "description": "Soft/hard/resume clip watermarks, backlog storage ceiling, minimum free disk floor, and batch accuracy mode.",
    },
    {
        "key": "daily_export",
        "title": "Automatic Daily Excel Export (.xlsx)",
        "description": "Scheduled daily IST Excel export toggle, destination folder path, and trigger time.",
    },
    {
        "key": "storage_and_controls",
        "title": "Clip Storage Path & Administrative Action Gates",
        "description": "Recorded MP4 storage folder path plus remote enable/disable gates for Factory Reset, Data Purge, Manual Exports, Scans, Reconnect, and Audit Logs.",
    },
]


def _opt(
    key: str,
    section: str,
    label: str,
    opt_type: str,
    default: Any,
    *,
    description: str = "",
    min_val: Optional[float] = None,
    max_val: Optional[float] = None,
    step: Optional[float] = None,
    choices: Optional[Tuple[Any, ...]] = None,
    unit: str = "",
    sensitive: bool = False,
    secret: bool = False,
    supports_allowed_values: bool = False,
    action_gate: bool = False,
) -> Dict[str, Any]:
    return {
        "key": key,
        "section": section,
        "label": label,
        "type": opt_type,
        "default": default,
        "description": description,
        "min": min_val,
        "max": max_val,
        "step": step,
        "choices": list(choices) if choices is not None else None,
        "unit": unit,
        "sensitive": bool(sensitive or secret),
        "secret": bool(secret),
        "supports_allowed_values": bool(supports_allowed_values and choices is not None),
        "action_gate": bool(action_gate),
    }


OPTIONS: List[Dict[str, Any]] = [
    # --- Section 1: pipeline_notifications (10 options) ---
    _opt("detection_confidence", "pipeline_notifications", "Detection Confidence", "float", 0.25,
         min_val=0.05, max_val=0.95, step=0.05, description="Minimum plate detector confidence threshold."),
    _opt("recognition_cooldown", "pipeline_notifications", "Same-Track Cooldown", "int", 60,
         min_val=0, max_val=3600, step=1, unit="s", description="Seconds before re-logging the same active track."),
    _opt("reappearance_toggle_seconds", "pipeline_notifications", "Reappearance Toggle Window", "int", 60,
         min_val=0, max_val=86400, step=1, unit="s", description="Minimum seconds before a reappearing plate toggles IN/OUT."),
    _opt("event_strategy", "pipeline_notifications", "Gate Event Strategy", "enum", "toggle",
         choices=("toggle", "line_crossing"), supports_allowed_values=True,
         description="How directional IN/OUT movements are determined."),
    _opt("clip_recording_enabled", "pipeline_notifications", "Motion Clip Recording Mode", "bool", True,
         description="Enable event-triggered MP4 clip recording."),
    _opt("clip_burn_plate_overlay", "pipeline_notifications", "Burn Plate Bounding Box + Confidence Into Clips", "bool", False,
         description="Default OFF (clean unmodified frames). When ON, burns detected plate bounding box and confidence into newly recorded and Telegram-delivered clips across all profiles."),
    _opt("telegram_notifications_enabled", "pipeline_notifications", "Telegram Alerts Enabled", "bool", True,
         description="Enable Telegram plate movement alert notifications."),
    _opt("ntfy_notifications_enabled", "pipeline_notifications", "ntfy.sh Alerts Enabled", "bool", True,
         description="Enable ntfy.sh mobile push notifications."),
    _opt("ntfy_topic", "pipeline_notifications", "ntfy.sh Topic", "str", "anpr_vehicle_events_demo",
         max_val=128, sensitive=True, description="Target ntfy.sh topic name."),
    _opt("telegram_owner_chat_id", "pipeline_notifications", "Telegram Owner Chat ID", "str", "",
         max_val=64, sensitive=True, description="Primary Telegram chat/group ID for movement alerts."),
    _opt("telegram_bot_token", "pipeline_notifications", "Primary Telegram Bot Token", "secret", "",
         max_val=128, secret=True, description="Write-only BotFather token for primary Telegram alerts (never echoed back in plaintext)."),

    # --- Section 2: telegram_clip_delivery (8 options) ---
    _opt("telegram_clip_delivery_enabled", "telegram_clip_delivery", "Telegram Clip Delivery Enabled", "bool", False,
         description="Enable automatic delivery of finalized MP4 clips to Telegram and eligible post-grace local cleanup."),
    _opt("telegram_clip_client_authorized", "telegram_clip_delivery", "Client Authorization Confirmed", "bool", False,
         description="Explicit client authorization required for Telegram clip delivery and post-grace clip cleanup."),
    _opt("telegram_clip_grace_period_hours", "telegram_clip_delivery", "Post-Delivery Grace Period", "float", 24.0,
         min_val=0.0, max_val=720.0, step=1.0, unit="h", description="Hours to retain delivered local clips before eligible cleanup."),
    _opt("telegram_clip_storage_ceiling_mb", "telegram_clip_delivery", "Local Clip Storage Ceiling", "int", 2048,
         min_val=50, max_val=500000, step=256, unit="MB", description="Disk alert ceiling for local video clips."),
    _opt("telegram_clip_max_attempts", "telegram_clip_delivery", "Max Delivery Retry Attempts", "int", 10,
         min_val=1, max_val=100, step=1, description="Maximum automatic Telegram upload retry attempts per clip."),
    _opt("telegram_clip_max_retry_hours", "telegram_clip_delivery", "Max Retry Window", "float", 24.0,
         min_val=1.0, max_val=168.0, step=1.0, unit="h", description="Maximum retry time window for failed uploads."),
    _opt("telegram_clip_chat_id", "telegram_clip_delivery", "Dedicated Clip Bot Chat ID", "str", "",
         max_val=64, sensitive=True, description="Optional dedicated Telegram chat/channel ID for video clips."),
    _opt("telegram_clip_bot_token", "telegram_clip_delivery", "Dedicated Clip Bot Token", "secret", "",
         max_val=128, secret=True, description="Write-only BotFather token for dedicated clip delivery bot."),

    # --- Section 3: network_monitor (5 options) ---
    _opt("network_monitor_enabled", "network_monitor", "Network Monitor Enabled", "bool", True,
         description="Enable continuous internet connectivity monitoring and offline warning dialog."),
    _opt("network_check_interval_s", "network_monitor", "Online Check Interval", "int", 15,
         min_val=5, max_val=300, step=1, unit="s", description="Seconds between connectivity probes while online."),
    _opt("network_offline_check_interval_s", "network_monitor", "Offline Recheck Interval", "int", 8,
         min_val=3, max_val=120, step=1, unit="s", description="Seconds between reconnect probes while offline."),
    _opt("network_warning_reappear_s", "network_monitor", "Offline Warning Reappear Interval", "int", 30,
         min_val=5, max_val=600, step=1, unit="s", description="Seconds before dismissed offline warning reappears."),
    _opt("notification_queue_max_pending", "network_monitor", "Max Pending Offline Notifications", "int", 500,
         min_val=25, max_val=5000, step=25, description="Maximum queued offline alert messages retained in SQLite."),

    # --- Section 4: night_mode (8 options) ---
    _opt("night_mode", "night_mode", "Night Mode Operation", "enum", "scheduled",
         choices=("scheduled", "auto", "enabled", "disabled"), supports_allowed_values=True,
         description="Low-light enhancement activation strategy."),
    _opt("night_schedule_start", "night_mode", "Schedule Start (IST)", "hhmm", "18:00",
         description="24-hour IST start time for Scheduled Night Mode."),
    _opt("night_schedule_end", "night_mode", "Schedule End (IST)", "hhmm", "06:00",
         description="24-hour IST end time for Scheduled Night Mode."),
    _opt("night_intensity", "night_mode", "Enhancement Intensity Preset", "enum", "medium",
         choices=("low", "medium", "high"), supports_allowed_values=True,
         description="Low-light enhancement preset intensity."),
    _opt("night_gamma", "night_mode", "Night Gamma", "float", 1.65,
         min_val=1.0, max_val=2.8, step=0.05, description="Gamma correction exponent for low-light frames."),
    _opt("night_clahe_strength", "night_mode", "Night CLAHE Clip Limit", "float", 2.4,
         min_val=0.5, max_val=5.0, step=0.1, description="CLAHE local contrast enhancement clip limit."),
    _opt("night_denoise_strength", "night_mode", "Night Denoise Strength", "float", 0.50,
         min_val=0.0, max_val=1.0, step=0.05, description="Low-light denoising blend strength."),
    _opt("night_sharpen_strength", "night_mode", "Night Sharpen Strength", "float", 0.40,
         min_val=0.0, max_val=1.0, step=0.05, description="Edge sharpening strength for night plate crops."),

    # --- Section 5: second_look (8 options) ---
    _opt("second_look_enabled", "second_look", "Second-Look Recovery Enabled", "bool", True,
         description="Enable background async recovery worker for missed or dark frames."),
    _opt("second_look_missing_plate_enabled", "second_look", "Recover Missing-Plate Vehicles", "bool", False,
         description="Submit detected vehicles without initial plate reads to Second-Look recovery."),
    _opt("second_look_delay_seconds", "second_look", "Delay Before Processing", "float", 1.5,
         min_val=0.0, max_val=30.0, step=0.25, unit="s", description="Delay before Second-Look processes queued frames."),
    _opt("second_look_sample_interval_seconds", "second_look", "Sampling Interval", "float", 2.0,
         min_val=0.1, max_val=60.0, step=0.5, unit="s", description="Minimum seconds between queued recovery frames."),
    _opt("second_look_max_queue_size", "second_look", "Max Bounded Queue Size", "int", 6,
         min_val=1, max_val=64, step=1, description="Maximum in-flight recovery frames."),
    _opt("second_look_intensity", "second_look", "Recovery Intensity", "enum", "high",
         choices=("medium", "high"), supports_allowed_values=True,
         description="Enhancement strength used by the recovery worker."),
    _opt("second_look_max_rois", "second_look", "Max Vehicle ROIs / Frame", "int", 4,
         min_val=1, max_val=16, step=1, description="Maximum vehicle ROIs scanned per recovery frame."),
    _opt("second_look_stale_ttl_seconds", "second_look", "Stale Frame TTL", "float", 35.0,
         min_val=1.0, max_val=180.0, step=5.0, unit="s", description="Drop recovery frames older than this age."),

    # --- Section 6: auto_clip_detection (5 options) ---
    _opt("auto_clip_detection_enabled", "auto_clip_detection", "Automatic Clip Detection Enabled", "bool", True,
         description="Enable periodic categorization of IN, OUT, and unrecognized clips."),
    _opt("auto_clip_detect_in", "auto_clip_detection", "Categorize IN Clips", "bool", True,
         description="Include IN movement clips in automatic detection."),
    _opt("auto_clip_detect_out", "auto_clip_detection", "Categorize OUT Clips", "bool", True,
         description="Include OUT movement clips in automatic detection."),
    _opt("auto_clip_detect_unrecognized", "auto_clip_detection", "Categorize Unrecognized Clips", "bool", True,
         description="Include unrecognized/unresolved clips in automatic detection."),
    _opt("auto_clip_history_days", "auto_clip_detection", "Historical Scan Window", "enum_int", 7,
         choices=VALID_AUTO_CLIP_HISTORY_DAYS, supports_allowed_values=True, unit="days",
         description="Number of trailing days included in automatic clip detection."),

    # --- Section 7: clip_profile (17 options) ---
    _opt("clip_processing_profile", "clip_profile", "Active Processing Profile", "enum", "BALANCED",
         choices=VALID_CLIP_PROCESSING_PROFILES, supports_allowed_values=True,
         description="Primary ANPR engine performance & accuracy profile."),
    _opt("profile_plate_stride", "clip_profile", "Plate Detection Stride", "int", 3,
         min_val=1, max_val=15, step=1, description="Frame stride between plate detections during clip analysis."),
    _opt("profile_vehicle_stride", "clip_profile", "Vehicle Detection Stride", "int", 6,
         min_val=1, max_val=30, step=1, description="Frame stride between vehicle detections."),
    _opt("profile_soft_plate_stride", "clip_profile", "Soft-Throttle Plate Stride", "int", 5,
         min_val=1, max_val=20, step=1, description="Plate stride when soft backlog watermark is active."),
    _opt("profile_soft_vehicle_stride", "clip_profile", "Soft-Throttle Vehicle Stride", "int", 10,
         min_val=1, max_val=40, step=1, description="Vehicle stride when soft backlog watermark is active."),
    _opt("profile_max_ocr_crops", "clip_profile", "Max OCR Crops per Clip", "int", 16,
         min_val=4, max_val=64, step=1, description="Maximum plate crops submitted to OCR per clip."),
    _opt("profile_max_roi_refinement", "clip_profile", "Max ROI Refinement Frames", "int", 12,
         min_val=0, max_val=48, step=1, description="Maximum vehicle ROI refinement frames per clip."),
    _opt("profile_local_refine_window", "clip_profile", "Local Refine Window", "int", 15,
         min_val=3, max_val=30, step=1, description="Frame window around best detection for local refinement."),
    _opt("profile_local_refine_max_frames", "clip_profile", "Local Refine Max Frames", "int", 36,
         min_val=0, max_val=90, step=1, description="Upper cap on local refinement frames."),
    _opt("profile_clip_night_intensity", "clip_profile", "Clip Night Enhancement Intensity", "enum", "medium",
         choices=("low", "medium", "high"), supports_allowed_values=True,
         description="Night enhancement intensity applied during background clip processing."),
    _opt("profile_fast_exit_min_obs", "clip_profile", "Fast-Exit Minimum Reads", "int", 6,
         min_val=3, max_val=12, step=1, description="Minimum corroborated readings before early clip exit."),
    _opt("profile_strict_two_line_only", "clip_profile", "Strict Two-Line Plate Split Only", "bool", False,
         description="Restrict two-line split OCR to strong aspect-ratio candidates."),
    _opt("profile_dedup_similar_frames", "clip_profile", "Deduplicate Similar Consecutive Frames", "bool", False,
         description="Skip near-identical consecutive plate crops to save OCR latency."),
    _opt("ufrt_min_confidence", "clip_profile", "UFRT Min Confidence", "float", 0.75,
         min_val=0.50, max_val=0.99, step=0.05, description="Minimum OCR confidence for ULTRA FAST REALTIME."),
    _opt("ufrt_ocr_frames", "clip_profile", "UFRT OCR Frames per Vehicle", "int", 1,
         min_val=1, max_val=5, step=1, description="Independent frames evaluated per passage in ULTRA FAST REALTIME."),
    _opt("usra_min_confidence", "clip_profile", "USRA Min Confidence", "float", 0.75,
         min_val=0.50, max_val=0.99, step=0.05, description="Minimum OCR confidence for ULTRA SUPERFAST REALTIME ACCURACY."),
    _opt("usra_ocr_frames", "clip_profile", "USRA OCR Frames per Vehicle", "int", 3,
         min_val=1, max_val=5, step=1, description="Independent frames evaluated per passage in ULTRA SUPERFAST REALTIME ACCURACY."),

    # --- Section 8: ultra_fast_air (14 options) ---
    _opt("air_primary_ocr_engine", "ultra_fast_air", "AIR Primary OCR Engine", "enum", "awiros_preferred",
         choices=VALID_AIR_PRIMARY_OCR_ENGINES, supports_allowed_values=True,
         description="Primary recognizer selection for ULTRA FAST AIR."),
    _opt("air_secondary_ocr_enabled", "ultra_fast_air", "AIR Conditional Secondary OCR", "bool", True,
         description="Enable conditional secondary OCR verification on uncertain primary readings."),
    _opt("air_secondary_confidence_trigger", "ultra_fast_air", "AIR Secondary Trigger Confidence", "float", 0.80,
         min_val=0.50, max_val=0.98, step=0.05, description="Invoke secondary OCR when primary confidence is below this threshold."),
    _opt("air_max_candidates_per_passage", "ultra_fast_air", "AIR Max Candidates / Passage", "int", 8,
         min_val=2, max_val=32, step=1, description="Maximum best-frame crops retained in RAM per active passage."),
    _opt("air_best_frame_quality_threshold", "ultra_fast_air", "AIR Best-Frame Quality Threshold", "float", 0.35,
         min_val=0.05, max_val=0.95, step=0.05, description="Minimum crop sharpness/quality score for OCR submission."),
    _opt("air_ocr_batch_size", "ultra_fast_air", "AIR OCR Micro-Batch Size (0=Auto)", "int", 0,
         min_val=0, max_val=16, step=1, description="Micro-batch size (0 uses target-machine capability manifest recommendation)."),
    _opt("air_max_batch_wait_ms", "ultra_fast_air", "AIR Max Batch Wait", "int", 35,
         min_val=5, max_val=250, step=5, unit="ms", description="Maximum wait before dispatching a partial OCR micro-batch."),
    _opt("air_min_corroboration", "ultra_fast_air", "AIR Min Corroboration Frames", "int", 2,
         min_val=1, max_val=5, step=1, description="Minimum independent frame corroborations required."),
    _opt("air_recognition_timeout_seconds", "ultra_fast_air", "AIR Recognition Timeout", "float", 6.0,
         min_val=1.0, max_val=30.0, step=0.5, unit="s", description="Maximum time to finalize an active AIR passage."),
    _opt("air_per_track_fallback_cadence", "ultra_fast_air", "AIR Per-Track Fallback Cadence", "int", 4,
         min_val=1, max_val=30, step=1, unit="frames", description="Run full-frame fallback every N frames per track."),
    _opt("air_per_track_miss_threshold", "ultra_fast_air", "AIR Per-Track Miss Threshold", "int", 3,
         min_val=1, max_val=20, step=1, unit="frames", description="Consecutive crop misses before triggering per-track full-frame fallback."),
    _opt("air_camera_fallback_cadence", "ultra_fast_air", "AIR Camera-Level Fallback Cadence", "int", 15,
         min_val=2, max_val=120, step=1, unit="frames", description="Full-frame camera scan cadence for unassociated plates."),
    _opt("air_evidence_overload_mode", "ultra_fast_air", "AIR Evidence Overload Mode", "enum", "spill_and_alert",
         choices=VALID_AIR_OVERLOAD_MODES, supports_allowed_values=True,
         description="Behavior under disk/DB/queue pressure (never silently discards evidence)."),
    _opt("air_vram_safety_margin_mb", "ultra_fast_air", "AIR VRAM Guard Safety Margin", "int", 512,
         min_val=64, max_val=8192, step=64, unit="MB", description="Free VRAM headroom reserved before loading models or growing batches."),

    # --- Section 9: file_backlog (6 options) ---
    _opt("file_backlog_soft_clips", "file_backlog", "Soft Throttle Watermark", "int", 40,
         min_val=2, max_val=500, step=1, unit="clips", description="Pending clip count where soft stride throttling begins."),
    _opt("file_backlog_hard_clips", "file_backlog", "Hard Pause Watermark", "int", 60,
         min_val=4, max_val=1000, step=1, unit="clips", description="Pending clip count where uploaded-video reading pauses."),
    _opt("file_backlog_resume_clips", "file_backlog", "Resume Watermark", "int", 35,
         min_val=1, max_val=999, step=1, unit="clips", description="Pending clip count where paused playback resumes."),
    _opt("file_backlog_hard_mb", "file_backlog", "Hard Backlog Storage Cap", "int", 500,
         min_val=50, max_val=20000, step=50, unit="MB", description="Pending clip directory megabyte ceiling."),
    _opt("file_backlog_min_free_disk_mb", "file_backlog", "Minimum Free Disk Floor", "int", 2048,
         min_val=256, max_val=50000, step=256, unit="MB", description="Pause new file backlog intake if free disk drops below this floor."),
    _opt("file_backlog_batch_accuracy_mode", "file_backlog", "Batch Accuracy Mode", "bool", False,
         description="Prioritize exhaustive clip accuracy over live file playback pace."),

    # --- Section 10: daily_export (3 options) ---
    _opt("daily_export_enabled", "daily_export", "Automatic Daily Excel Export Enabled", "bool", False,
         description="Automatically export today's confirmed + unresolved events to .xlsx once daily."),
    _opt("daily_export_dir", "daily_export", "Daily Export Destination Folder", "path", "",
         max_val=260, description="Local destination folder path for daily .xlsx files (blank = default exports folder)."),
    _opt("daily_export_time", "daily_export", "Daily Export Time (IST)", "hhmm", "23:55",
         description="24-hour IST daily trigger time (requires app to be running)."),

    # --- Section 11: storage_and_controls (9 options) ---
    _opt("clips_storage_dir", "storage_and_controls", "Recorded Clips Storage Folder", "path", "",
         max_val=260, description="Folder path where event MP4 clips are archived (blank = default captures/events)."),
    _opt("allow_factory_reset", "storage_and_controls", "Allow Local Factory Reset", "bool", True,
         action_gate=True, description="Allow local admin to run 'Reset All Settings to Factory Defaults'."),
    _opt("allow_data_purge", "storage_and_controls", "Allow Local Data Retention Purge", "bool", True,
         action_gate=True, description="Allow local admin to execute Data Retention & Purge operations."),
    _opt("allow_manual_daily_export", "storage_and_controls", "Allow Manual 'Export Now'", "bool", True,
         action_gate=True, description="Allow local admin to trigger on-demand daily Excel export."),
    _opt("allow_manual_auto_clip_scan", "storage_and_controls", "Allow Manual Clip Detection Scan", "bool", True,
         action_gate=True, description="Allow local admin to trigger manual Automatic Clip Detection scans and default restores."),
    _opt("allow_camera_reconnect", "storage_and_controls", "Allow Camera Reconnect Action", "bool", True,
         action_gate=True, description="Allow local operator/admin to trigger Camera Reconnect in System/Engine."),
    _opt("allow_audit_log_view", "storage_and_controls", "Allow System & License Log Viewer", "bool", True,
         action_gate=True, description="Allow local admin to inspect the System & License Audit Terminal."),
    _opt("allow_telegram_test_clip", "storage_and_controls", "Allow Telegram Test Connection / Test Clip", "bool", True,
         action_gate=True, description="Allow local admin to run Telegram connection tests and send test video clips."),
    _opt("allow_air_manifest_revalidate", "storage_and_controls", "Allow AIR Capability Revalidation", "bool", True,
         action_gate=True, description="Allow local admin to re-probe the ULTRA FAST AIR hardware capability manifest."),
]

OPTIONS_BY_KEY: Dict[str, Dict[str, Any]] = {o["key"]: o for o in OPTIONS}
SECTIONS_BY_KEY: Dict[str, Dict[str, str]] = {s["key"]: s for s in SECTIONS}


def _normalize_hhmm(raw: Any) -> str:
    txt = str(raw or "").strip()
    m = _HHMM_RE.match(txt)
    if not m:
        raise ValueError(f"Expected 24-hour HH:MM time, got {raw!r}")
    return f"{int(m.group(1)):02d}:{int(m.group(2)):02d}"


def validate_option_value(key: str, raw_value: Any) -> Any:
    """Validate and coerce a single System/Engine option value strictly against the catalog."""
    spec = OPTIONS_BY_KEY.get(key)
    if spec is None:
        raise ValueError(f"Unknown System/Engine option key: {key!r}")

    otype = spec["type"]
    if otype == "bool":
        if isinstance(raw_value, bool):
            return raw_value
        if isinstance(raw_value, (int, float)) and raw_value in (0, 1):
            return bool(raw_value)
        if isinstance(raw_value, str):
            low = raw_value.strip().lower()
            if low in ("true", "1", "yes", "on"):
                return True
            if low in ("false", "0", "no", "off"):
                return False
        raise ValueError(f"Option '{key}' requires a boolean value, got {raw_value!r}")

    if otype == "int":
        if isinstance(raw_value, bool) or raw_value is None or raw_value == "":
            raise ValueError(f"Option '{key}' requires an integer value, got {raw_value!r}")
        try:
            iv = int(raw_value) if not isinstance(raw_value, float) else (int(raw_value) if raw_value.is_integer() else None)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Option '{key}' requires an integer value, got {raw_value!r}") from exc
        if iv is None:
            raise ValueError(f"Option '{key}' requires a whole integer, got {raw_value!r}")
        if spec["min"] is not None and iv < int(spec["min"]):
            raise ValueError(f"Option '{key}' must be >= {int(spec['min'])}, got {iv}")
        if spec["max"] is not None and iv > int(spec["max"]):
            raise ValueError(f"Option '{key}' must be <= {int(spec['max'])}, got {iv}")
        return iv

    if otype == "float":
        if isinstance(raw_value, bool) or raw_value is None or raw_value == "":
            raise ValueError(f"Option '{key}' requires a numeric value, got {raw_value!r}")
        try:
            fv = float(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Option '{key}' requires a numeric value, got {raw_value!r}") from exc
        if spec["min"] is not None and fv < float(spec["min"]):
            raise ValueError(f"Option '{key}' must be >= {spec['min']}, got {fv}")
        if spec["max"] is not None and fv > float(spec["max"]):
            raise ValueError(f"Option '{key}' must be <= {spec['max']}, got {fv}")
        return round(fv, 3)

    if otype == "enum":
        if not isinstance(raw_value, str):
            raise ValueError(f"Option '{key}' requires a string choice, got {raw_value!r}")
        choices = spec["choices"] or []
        val_clean = raw_value.strip()
        for ch in choices:
            if val_clean == ch or val_clean.lower() == str(ch).lower():
                return ch
        raise ValueError(f"Option '{key}' must be one of {choices}, got {raw_value!r}")

    if otype == "enum_int":
        if isinstance(raw_value, bool) or raw_value is None or raw_value == "":
            raise ValueError(f"Option '{key}' requires an integer choice, got {raw_value!r}")
        try:
            iv = int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Option '{key}' requires an integer choice, got {raw_value!r}") from exc
        choices = spec["choices"] or []
        if iv not in choices:
            raise ValueError(f"Option '{key}' must be one of {choices}, got {iv}")
        return iv

    if otype == "hhmm":
        return _normalize_hhmm(raw_value)

    if otype in ("str", "path", "secret"):
        if raw_value is None:
            return ""
        if not isinstance(raw_value, str):
            raise ValueError(f"Option '{key}' requires a string value, got {type(raw_value).__name__}")
        txt = raw_value.strip()
        max_len = int(spec["max"] or 260)
        if len(txt) > max_len:
            raise ValueError(f"Option '{key}' exceeds maximum length {max_len}")
        if "\x00" in txt or "\n" in txt or "\r" in txt:
            raise ValueError(f"Option '{key}' contains invalid control characters")
        return txt

    raise ValueError(f"Unsupported option type {otype!r} for '{key}'")


def mask_secret_value(raw: Optional[str]) -> str:
    """Return a non-reversible masked fingerprint for secret values (e.g., Telegram bot tokens)."""
    tok = str(raw or "").strip()
    if not tok:
        return "Not configured"
    bot_id = tok.split(":", 1)[0] if ":" in tok else ""
    tail = tok[-4:] if len(tok) >= 4 else "****"
    fp = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:10]
    if bot_id.isdigit():
        return f"Configured (bot_id={bot_id} ...{tail} #{fp})"
    return f"Configured (...{tail} #{fp})"


def normalize_policy_rules(
    raw_rules: Any,
    *,
    existing_rules: Optional[Dict[str, Dict[str, Any]]] = None,
    allow_keep_secret_sentinel: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """
    Validate and canonicalize a complete policy `rules` mapping `{option_key: rule}`.
    Only active rules (mode != 'customer_managed' OR non-empty `allowed_values`) are stored.
    Raises `ValueError` on unknown keys, invalid modes, or invalid typed values.
    """
    if raw_rules is None:
        return {}
    if not isinstance(raw_rules, dict):
        raise ValueError("Policy 'rules' must be a JSON object mapping option keys to rule objects.")

    existing = existing_rules if isinstance(existing_rules, dict) else {}
    out: Dict[str, Dict[str, Any]] = {}

    for key, raw_rule in sorted(raw_rules.items()):
        if key not in OPTIONS_BY_KEY:
            raise ValueError(f"Unknown System/Engine policy option: {key!r}")
        if raw_rule is None:
            continue
        if not isinstance(raw_rule, dict):
            raise ValueError(f"Policy rule for '{key}' must be an object.")

        spec = OPTIONS_BY_KEY[key]
        mode = str(raw_rule.get("mode") or "customer_managed").strip().lower()
        if mode not in VALID_POLICY_MODES:
            raise ValueError(f"Invalid policy mode {mode!r} for '{key}'; expected one of {VALID_POLICY_MODES}.")

        clean_rule: Dict[str, Any] = {"mode": mode}

        # Validate optional allowed_values restriction (for enum / enum_int options)
        raw_allowed = raw_rule.get("allowed_values")
        allowed_vals: Optional[List[Any]] = None
        if raw_allowed is not None:
            if not spec["supports_allowed_values"]:
                raise ValueError(f"Option '{key}' does not support allowed_values restrictions.")
            if not isinstance(raw_allowed, list):
                raise ValueError(f"allowed_values for '{key}' must be a list.")
            seen: List[Any] = []
            for item in raw_allowed:
                coerced = validate_option_value(key, item)
                if coerced not in seen:
                    seen.append(coerced)
            all_choices = spec["choices"] or []
            if seen and len(seen) < len(all_choices):
                allowed_vals = seen
            elif not seen and len(raw_allowed) == 0:
                allowed_vals = None

        # Value handling for modes that push a value
        if mode in ("recommended", "enforced"):
            raw_val = raw_rule.get("value")
            if spec["secret"] and allow_keep_secret_sentinel and raw_val == KEEP_SECRET_SENTINEL:
                prev_rule = existing.get(key) if isinstance(existing.get(key), dict) else {}
                if "value" in prev_rule:
                    clean_rule["value"] = prev_rule["value"]
                else:
                    clean_rule["value"] = ""
            else:
                if raw_val is None:
                    raise ValueError(f"Option '{key}' with mode='{mode}' requires an explicit 'value'.")
                coerced_val = validate_option_value(key, raw_val)
                if allowed_vals is not None and coerced_val not in allowed_vals:
                    raise ValueError(
                        f"Option '{key}' value {coerced_val!r} is outside allowed_values {allowed_vals!r}."
                    )
                clean_rule["value"] = coerced_val

        if allowed_vals is not None:
            clean_rule["allowed_values"] = allowed_vals

        # Drop pure default customer_managed rules with no restrictions
        if mode == "customer_managed" and "allowed_values" not in clean_rule:
            continue
        out[key] = clean_rule

    # Cross-field invariant: enforced clip_delivery_enabled=True requires client_authorized != False
    if (
        out.get("telegram_clip_delivery_enabled", {}).get("mode") == "enforced"
        and out.get("telegram_clip_delivery_enabled", {}).get("value") is True
        and out.get("telegram_clip_client_authorized", {}).get("mode") == "enforced"
        and out.get("telegram_clip_client_authorized", {}).get("value") is False
    ):
        raise ValueError(
            "Cannot simultaneously enforce telegram_clip_delivery_enabled=True and telegram_clip_client_authorized=False."
        )

    return out


def canonical_rules_json(rules: Dict[str, Dict[str, Any]]) -> str:
    return json.dumps(rules or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_policy_sha256(rules: Dict[str, Dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_rules_json(rules).encode("utf-8")).hexdigest()


def redact_policy_rules_for_admin(rules: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    """Return a copy of policy rules safe to send to Admin UI / audit logs (never echoing raw secrets)."""
    if not isinstance(rules, dict):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for key, rule in sorted(rules.items()):
        if not isinstance(rule, dict):
            continue
        spec = OPTIONS_BY_KEY.get(key)
        copied = dict(rule)
        if spec and spec.get("secret") and "value" in copied:
            raw_secret = str(copied.get("value") or "").strip()
            copied["has_value"] = bool(raw_secret)
            copied["masked_value"] = mask_secret_value(raw_secret)
            copied["value"] = KEEP_SECRET_SENTINEL if raw_secret else ""
        out[key] = copied
    return out


def redact_reported_state(raw_state: Any) -> Dict[str, Any]:
    """Keep only known catalog keys from a client's reported state and redact any secret fields."""
    if not isinstance(raw_state, dict):
        return {}
    out: Dict[str, Any] = {}
    for key, val in raw_state.items():
        spec = OPTIONS_BY_KEY.get(key)
        if spec is None:
            continue
        if spec["secret"]:
            if isinstance(val, str):
                txt = val.strip()
                if txt.startswith("Configured (") or txt == "Not configured":
                    out[key] = txt[:96]
                else:
                    out[key] = mask_secret_value(txt)
            else:
                out[key] = "Not configured"
            continue
        try:
            out[key] = validate_option_value(key, val)
        except ValueError:
            if isinstance(val, (str, int, float, bool)):
                out[key] = val if not isinstance(val, str) else val[:260]
    return out


def summarize_policy_counts(rules: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, int]:
    enforced = 0
    locked = 0
    recommended = 0
    restricted = 0
    for rule in (rules or {}).values():
        if not isinstance(rule, dict):
            continue
        m = str(rule.get("mode") or "customer_managed").lower()
        if m == "enforced":
            enforced += 1
        elif m == "locked":
            locked += 1
        elif m == "recommended":
            recommended += 1
        if rule.get("allowed_values"):
            restricted += 1
    return {
        "total_rules": len(rules or {}),
        "enforced": enforced,
        "locked": locked,
        "recommended": recommended,
        "restricted": restricted,
    }


def export_catalog_for_ui() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "modes": list(VALID_POLICY_MODES),
        "keep_secret_sentinel": KEEP_SECRET_SENTINEL,
        "sections": list(SECTIONS),
        "options": list(OPTIONS),
    }
