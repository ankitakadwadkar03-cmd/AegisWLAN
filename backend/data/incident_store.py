"""SQLite storage module for NetShield incidents."""

import datetime
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

# Resolve the database path relative to this file so it works regardless of
# the current working directory (Flask from backend/, sniffer from packet_capture/, etc.).
_DATA_DIR = Path(__file__).resolve().parent
DB_PATH = _DATA_DIR / "netshield.db"

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at               TEXT    NOT NULL,
    prediction               INTEGER NOT NULL,
    label                    TEXT    NOT NULL,
    attack_probability       REAL    NOT NULL,
    normal_probability       REAL    NOT NULL,
    total_packets            INTEGER NOT NULL,
    window_start             REAL    NOT NULL,
    window_end               REAL    NOT NULL,
    feature_count            INTEGER NOT NULL,
    severity                 TEXT    NOT NULL DEFAULT 'High',
    status                   TEXT    NOT NULL DEFAULT 'New',
    attack_category          TEXT,
    observed_bssid           TEXT,
    observed_ssid            TEXT,
    observed_source_mac      TEXT,
    observed_destination_mac TEXT,
    observed_channel         TEXT,
    attribution_note         TEXT,
    evidence_metadata_json   TEXT,
    features_json            TEXT
);

CREATE TABLE IF NOT EXISTS pcap_analyses (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    filename           TEXT    NOT NULL,
    file_size_bytes    INTEGER NOT NULL,
    created_at         TEXT    NOT NULL,
    duration_seconds   REAL    NOT NULL,
    total_packets      INTEGER NOT NULL,
    analyzed_windows   INTEGER NOT NULL,
    normal_windows     INTEGER NOT NULL,
    attack_windows     INTEGER NOT NULL,
    attacks_detected   INTEGER NOT NULL,
    attack_categories  TEXT    NOT NULL,
    window_results     TEXT    NOT NULL,
    features_matched   INTEGER NOT NULL DEFAULT 31,
    status             TEXT    NOT NULL DEFAULT 'completed'
);

CREATE TABLE IF NOT EXISTS ml_test_runs (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset_name            TEXT    NOT NULL,
    dataset_path            TEXT    NOT NULL,
    evaluated_at            TEXT    NOT NULL,
    total_samples           INTEGER NOT NULL,
    features_matched        INTEGER NOT NULL,
    total_features_required INTEGER NOT NULL,
    accuracy                REAL    NOT NULL,
    precision               REAL    NOT NULL,
    recall                  REAL    NOT NULL,
    f1_score                REAL    NOT NULL,
    confusion_matrix        TEXT    NOT NULL,
    per_class_metrics       TEXT    NOT NULL,
    classification_report   TEXT    NOT NULL,
    status                  TEXT    NOT NULL DEFAULT 'completed'
);

CREATE TABLE IF NOT EXISTS targeted_analysis_jobs (
    analysis_id         TEXT PRIMARY KEY,
    bssid               TEXT NOT NULL,
    ssid                TEXT NOT NULL,
    channel             INTEGER NOT NULL,
    interface           TEXT,
    monitor_interface   TEXT,
    duration_seconds    REAL NOT NULL,
    status              TEXT NOT NULL,
    phase               TEXT NOT NULL,
    scanner_was_running INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    completed_at        TEXT,
    error_message       TEXT,
    result_json         TEXT,
    cleanup_status      TEXT,
    cleanup_error       TEXT
);

CREATE TABLE IF NOT EXISTS wips_defense_mode (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    mode               TEXT    NOT NULL,
    emergency_stop     INTEGER NOT NULL DEFAULT 0,
    changed_at         TEXT    NOT NULL,
    changed_by         TEXT    NOT NULL DEFAULT 'admin',
    reason             TEXT
);

CREATE TABLE IF NOT EXISTS network_identities (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    bssid               TEXT    NOT NULL UNIQUE,
    ssid                TEXT    NOT NULL,
    trust_tier          TEXT    NOT NULL DEFAULT 'UNCLASSIFIED',
    organization        TEXT,
    location_zone       TEXT,
    verification_status TEXT    NOT NULL DEFAULT 'UNVERIFIED',
    last_observed       TEXT,
    notes               TEXT,
    updated_by          TEXT    NOT NULL DEFAULT 'admin',
    updated_at          TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS wips_policies (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id          TEXT    NOT NULL UNIQUE,
    name               TEXT    NOT NULL,
    description        TEXT    NOT NULL,
    category           TEXT    NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 1,
    evaluation_mode    TEXT    NOT NULL DEFAULT 'AUDIT_ONLY',
    severity           TEXT    NOT NULL DEFAULT 'High',
    scope              TEXT    NOT NULL DEFAULT 'ALL_NETWORKS',
    conditions_json    TEXT    NOT NULL DEFAULT '{}',
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL,
    modified_by        TEXT    NOT NULL DEFAULT 'admin'
);

CREATE TABLE IF NOT EXISTS wips_response_requests (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id        INTEGER,
    target_bssid       TEXT    NOT NULL,
    target_ssid        TEXT,
    triggering_policy  TEXT    NOT NULL,
    reason             TEXT    NOT NULL,
    risk_level         TEXT    NOT NULL DEFAULT 'High',
    status             TEXT    NOT NULL DEFAULT 'PENDING',
    requested_at       TEXT    NOT NULL,
    reviewed_at        TEXT,
    reviewed_by        TEXT,
    review_notes       TEXT,
    authorized_scope   TEXT,
    response_method    TEXT    NOT NULL DEFAULT 'INFRASTRUCTURE_MAC_BLACKLIST'
);

CREATE TABLE IF NOT EXISTS wips_active_responses (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id         INTEGER,
    target_bssid       TEXT    NOT NULL,
    target_ssid        TEXT,
    response_method    TEXT    NOT NULL,
    authorized_scope   TEXT    NOT NULL,
    initiated_by       TEXT    NOT NULL,
    started_at         TEXT    NOT NULL,
    state              TEXT    NOT NULL DEFAULT 'IN_PROGRESS',
    terminated_at      TEXT,
    terminated_by      TEXT,
    result_summary     TEXT
);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp          TEXT    NOT NULL,
    actor              TEXT    NOT NULL DEFAULT 'admin',
    role               TEXT    NOT NULL DEFAULT 'ADMINISTRATOR',
    action             TEXT    NOT NULL,
    target_entity      TEXT    NOT NULL,
    details_json       TEXT    NOT NULL DEFAULT '{}',
    ip_address         TEXT    NOT NULL DEFAULT '127.0.0.1'
);

CREATE TABLE IF NOT EXISTS system_settings (
    key                TEXT PRIMARY KEY,
    value_json         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    updated_by         TEXT NOT NULL DEFAULT 'admin'
);

"""

_INCIDENT_MIGRATION_COLUMNS = (
    ("attack_category", "TEXT"),
    ("observed_bssid", "TEXT"),
    ("observed_ssid", "TEXT"),
    ("observed_source_mac", "TEXT"),
    ("observed_destination_mac", "TEXT"),
    ("observed_channel", "TEXT"),
    ("attribution_note", "TEXT"),
    ("evidence_metadata_json", "TEXT"),
    ("features_json", "TEXT"),
)

_INSERT_INCIDENT_SQL = """
INSERT INTO incidents (
    created_at,
    prediction,
    label,
    attack_probability,
    normal_probability,
    total_packets,
    window_start,
    window_end,
    feature_count,
    severity,
    status,
    attack_category,
    observed_bssid,
    observed_ssid,
    observed_source_mac,
    observed_destination_mac,
    observed_channel,
    attribution_note,
    evidence_metadata_json,
    features_json
) VALUES (
    :created_at,
    :prediction,
    :label,
    :attack_probability,
    :normal_probability,
    :total_packets,
    :window_start,
    :window_end,
    :feature_count,
    :severity,
    :status,
    :attack_category,
    :observed_bssid,
    :observed_ssid,
    :observed_source_mac,
    :observed_destination_mac,
    :observed_channel,
    :attribution_note,
    :evidence_metadata_json,
    :features_json
);
"""


def _migrate_incidents_table(cursor: sqlite3.Cursor) -> None:
    """Safely add nullable forensic evidence columns to existing incidents tables."""
    cursor.execute("PRAGMA table_info(incidents);")
    existing_cols = {row[1] for row in cursor.fetchall()}
    if not existing_cols:
        return
    for col_name, col_type in _INCIDENT_MIGRATION_COLUMNS:
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_type};")


def _safe_json_loads(raw_value: str | None) -> dict | None:
    """Parse stored JSON text safely, returning None when absent or invalid."""
    if not raw_value:
        return None
    try:
        parsed = json.loads(raw_value)
        return parsed if isinstance(parsed, dict) else None
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


def _serialize_incident_row(row: sqlite3.Row) -> dict:
    """Convert an incidents SQLite row to a backward-compatible API dictionary."""
    raw = dict(row)
    evidence_metadata = _safe_json_loads(raw.pop("evidence_metadata_json", None))
    features = _safe_json_loads(raw.pop("features_json", None))
    raw["evidence_metadata"] = evidence_metadata
    raw["features"] = features
    return raw


def initialize_database() -> None:
    """Create the database file and all required tables if they do not exist."""
    _DATA_DIR.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript(_CREATE_TABLE_SQL)
        # Migrate any missing columns if tables already existed
        cursor = conn.cursor()
        _migrate_incidents_table(cursor)
        cursor.execute("PRAGMA table_info(targeted_analysis_jobs);")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if existing_cols:
            if "cleanup_status" not in existing_cols:
                cursor.execute("ALTER TABLE targeted_analysis_jobs ADD COLUMN cleanup_status TEXT;")
            if "cleanup_error" not in existing_cols:
                cursor.execute("ALTER TABLE targeted_analysis_jobs ADD COLUMN cleanup_error TEXT;")

        # Seed initial wips_defense_mode if empty
        cursor.execute("SELECT count(*) FROM wips_defense_mode;")
        if cursor.fetchone()[0] == 0:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            cursor.execute(
                "INSERT INTO wips_defense_mode (mode, emergency_stop, changed_at, changed_by, reason) VALUES (?, ?, ?, ?, ?);",
                ("PASSIVE_WIDS", 0, now_iso, "system", "Initial system initialization")
            )

        # Seed standard initial policies if empty
        cursor.execute("SELECT count(*) FROM wips_policies;")
        if cursor.fetchone()[0] == 0:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            initial_policies = [
                ("POL-01", "Minimum Encryption Baseline", "ENCRYPTION_BASELINE", "Flags networks utilizing unencrypted or deprecated security (Open, WEP, TKIP).", 1, "AUDIT_ONLY", "High", "ALL_NETWORKS", json.dumps({"min_security": "WPA2-AES", "flag_open": True, "flag_wep": True})),
                ("POL-02", "Corporate SSID Impersonation", "SSID_IMPERSONATION", "Detects unsanctioned BSSIDs broadcasting authorized corporate SSIDs (Evil Twin).", 1, "SUPERVISED", "Critical", "UNCLASSIFIED_ONLY", json.dumps({"match_mode": "exact_ssid", "alert_on_unsanctioned": True})),
                ("POL-03", "Unauthorized Proximity Access Point", "UNAUTHORIZED_AP", "Identifies high-power unclassified access points operating in the local airspace.", 1, "AUDIT_ONLY", "High", "ALL_NETWORKS", json.dumps({"rssi_threshold_dbm": -65, "require_manual_review": True})),
                ("POL-04", "Deauthentication Flood Anomaly", "WIRELESS_ANOMALY", "Flags rapid bursts of deauthentication or disassociation frames targeting local stations.", 1, "SUPERVISED", "Critical", "ALL_NETWORKS", json.dumps({"deauth_pps_threshold": 15, "burst_window_seconds": 5})),
                ("POL-05", "Unverified Network Trust Classification", "TRUST_CLASSIFICATION", "Flags newly observed wireless devices that remain unclassified after observation.", 1, "AUDIT_ONLY", "Medium", "UNCLASSIFIED_ONLY", json.dumps({"grace_period_hours": 24}))
            ]
            for p_id, p_name, p_cat, p_desc, p_en, p_mode, p_sev, p_scope, p_cond in initial_policies:
                cursor.execute(
                    "INSERT INTO wips_policies (policy_id, name, category, description, enabled, evaluation_mode, severity, scope, conditions_json, created_at, updated_at, modified_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    (p_id, p_name, p_cat, p_desc, p_en, p_mode, p_sev, p_scope, p_cond, now_iso, now_iso, "system")
                )

        # Seed default retention settings if empty
        cursor.execute("SELECT count(*) FROM system_settings WHERE key = 'data_retention';")
        if cursor.fetchone()[0] == 0:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            default_retention = {
                "logs_days": 14,
                "incidents_days": 30,
                "pcaps_days": 30,
                "scanner_history_days": 7,
                "audit_logs_days": 90
            }
            cursor.execute(
                "INSERT INTO system_settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?);",
                ("data_retention", json.dumps(default_retention), now_iso, "system")
            )

        conn.commit()


def _serialize_json_field(value: Any) -> str | None:
    """Serialize dict metadata/features to JSON text when provided."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return json.dumps(value)
    return None


def create_incident(result: dict) -> int:
    """Insert one incident row from a completed ML inference result.

    Args:
        result: A dictionary produced by V3InferenceService.analyze_window(),
                optionally enriched with observed forensic metadata.
                Must contain prediction == 1 (attack detected).

    Returns:
        The integer row ID of the newly inserted incident.

    Raises:
        ValueError: If result["prediction"] is not 1. Nothing is inserted.
    """
    if result.get("prediction") != 1:
        raise ValueError(
            f"create_incident() only stores attack detections (prediction == 1). "
            f"Got prediction={result.get('prediction')!r}."
        )

    import datetime

    evidence_json = _serialize_json_field(
        result.get("evidence_metadata")
        if result.get("evidence_metadata") is not None
        else result.get("evidence_metadata_json")
    )
    features_json = _serialize_json_field(
        result.get("features")
        if result.get("features") is not None
        else result.get("features_json")
    )

    row = {
        "created_at": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "prediction": int(result["prediction"]),
        "label": str(result["label"]),
        "attack_probability": float(result["attack_probability"]),
        "normal_probability": float(result["normal_probability"]),
        "total_packets": int(result["total_packets"]),
        "window_start": float(result["window_start"]),
        "window_end": float(result["window_end"]),
        "feature_count": int(result["feature_count"]),
        "severity": str(result.get("severity", "High")),
        "status": str(result.get("status", "New")),
        "attack_category": result.get("attack_category"),
        "observed_bssid": result.get("observed_bssid"),
        "observed_ssid": result.get("observed_ssid"),
        "observed_source_mac": result.get("observed_source_mac"),
        "observed_destination_mac": result.get("observed_destination_mac"),
        "observed_channel": (
            str(result["observed_channel"])
            if result.get("observed_channel") is not None
            else None
        ),
        "attribution_note": result.get("attribution_note"),
        "evidence_metadata_json": evidence_json,
        "features_json": features_json,
    }

    with sqlite3.connect(DB_PATH) as conn:
        _migrate_incidents_table(conn.cursor())
        cursor = conn.execute(_INSERT_INCIDENT_SQL, row)
        conn.commit()
        return cursor.lastrowid


_BASE_INCIDENT_COLUMNS = (
    "id",
    "created_at",
    "prediction",
    "label",
    "attack_probability",
    "normal_probability",
    "total_packets",
    "window_start",
    "window_end",
    "feature_count",
    "severity",
    "status",
)
_ALL_INCIDENT_COLUMNS = _BASE_INCIDENT_COLUMNS + tuple(
    col_name for col_name, _ in _INCIDENT_MIGRATION_COLUMNS
)


def _fetch_incidents(where_sql: str = "", params: tuple = (), order_sql: str = "ORDER BY id DESC") -> list[dict]:
    """Read incidents safely even if an external DB has not yet been migrated."""
    if not DB_PATH.exists():
        return []

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        existing_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(incidents);").fetchall()
        }
        if not existing_cols:
            return []

        select_exprs = [
            col if col in existing_cols else f"NULL AS {col}"
            for col in _ALL_INCIDENT_COLUMNS
        ]
        sql = f"SELECT {', '.join(select_exprs)} FROM incidents {where_sql} {order_sql};"
        cursor = conn.execute(sql, params)
        return [_serialize_incident_row(row) for row in cursor.fetchall()]


def get_incidents() -> list[dict]:
    """Retrieve all incident records from the database, newest first.

    Returns:
        A list of incident dictionaries ordered by id DESC.
        Returns an empty list when there are no incident rows.
    """
    return _fetch_incidents()


VALID_INCIDENT_STATUSES = {"New", "Investigating", "Resolved"}


def get_incident_by_id(incident_id: int) -> dict | None:
    """Retrieve a single incident by its ID."""
    rows = _fetch_incidents(where_sql="WHERE id = ?", params=(incident_id,), order_sql="")
    return rows[0] if rows else None


def update_incident_status(incident_id: int, new_status: str) -> dict | None:
    """Update the triage status of an existing incident.

    Args:
        incident_id: The integer primary key of the incident.
        new_status: One of 'New', 'Investigating', or 'Resolved'.

    Returns:
        The updated incident dictionary if found and updated, or None if not found.

    Raises:
        ValueError: If new_status is not a string or not in VALID_INCIDENT_STATUSES.
    """
    if not isinstance(new_status, str):
        raise ValueError(
            f"Invalid incident status type {type(new_status).__name__}. "
            "Status must be a string."
        )

    clean_status = new_status.strip()
    if clean_status not in VALID_INCIDENT_STATUSES:
        raise ValueError(
            f"Invalid incident status '{new_status}'. "
            f"Must be one of {sorted(VALID_INCIDENT_STATUSES)}."
        )

    if not DB_PATH.exists():
        return None

    update_sql = "UPDATE incidents SET status = ? WHERE id = ?;"

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(update_sql, (clean_status, incident_id))
        conn.commit()
        if cursor.rowcount == 0:
            return None

    return get_incident_by_id(incident_id)


def save_pcap_analysis(report: dict) -> int:
    """Store a completed PCAP analysis report in the database."""
    initialize_database()

    summary = report.get("summary", {})
    categories = report.get("attack_categories", {})
    windows = report.get("windows", [])

    row = {
        "filename": str(report.get("filename", "unknown.pcap")),
        "file_size_bytes": int(report.get("file_size_bytes", 0)),
        "created_at": str(report.get("analyzed_at", "")),
        "duration_seconds": float(summary.get("duration_seconds", 0.0)),
        "total_packets": int(summary.get("total_packets", 0)),
        "analyzed_windows": int(summary.get("analyzed_windows", 0)),
        "normal_windows": int(summary.get("normal_windows", 0)),
        "attack_windows": int(summary.get("attack_windows", 0)),
        "attacks_detected": int(summary.get("attack_windows", 0)),
        "attack_categories": json.dumps(categories),
        "window_results": json.dumps(windows),
        "features_matched": int(report.get("features_matched", 31)),
        "status": "completed",
    }

    sql = """
    INSERT INTO pcap_analyses (
        filename, file_size_bytes, created_at, duration_seconds,
        total_packets, analyzed_windows, normal_windows, attack_windows,
        attacks_detected, attack_categories, window_results,
        features_matched, status
    ) VALUES (
        :filename, :file_size_bytes, :created_at, :duration_seconds,
        :total_packets, :analyzed_windows, :normal_windows, :attack_windows,
        :attacks_detected, :attack_categories, :window_results,
        :features_matched, :status
    );
    """

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(sql, row)
        conn.commit()
        return cursor.lastrowid


def get_pcap_analyses() -> list[dict]:
    """Retrieve list of PCAP analyses without large window blobs."""
    if not DB_PATH.exists():
        return []

    sql = """
    SELECT
        id, filename, file_size_bytes, created_at, duration_seconds,
        total_packets, analyzed_windows, normal_windows, attack_windows,
        attacks_detected, attack_categories, features_matched, status
    FROM pcap_analyses
    ORDER BY id DESC;
    """

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql)
        rows = []
        for r in cursor.fetchall():
            d = dict(r)
            try:
                d["attack_categories"] = json.loads(d.get("attack_categories") or "{}")
            except Exception:
                d["attack_categories"] = {}
            rows.append(d)
        return rows


def get_pcap_analysis_by_id(analysis_id: int) -> dict | None:
    """Retrieve full PCAP analysis including window results."""
    if not DB_PATH.exists():
        return None

    sql = """
    SELECT
        id, filename, file_size_bytes, created_at, duration_seconds,
        total_packets, analyzed_windows, normal_windows, attack_windows,
        attacks_detected, attack_categories, window_results,
        features_matched, status
    FROM pcap_analyses
    WHERE id = ?;
    """

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql, (analysis_id,))
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["attack_categories"] = json.loads(d.get("attack_categories") or "{}")
        except Exception:
            d["attack_categories"] = {}
        try:
            d["window_results"] = json.loads(d.get("window_results") or "[]")
        except Exception:
            d["window_results"] = []
        return d


def save_ml_test_run(eval_report: dict) -> int:
    """Store an ML test evaluation report in the database."""
    initialize_database()

    summary = eval_report.get("metrics", {})
    cm = eval_report.get("confusion_matrix", {})
    per_class = eval_report.get("per_class_metrics", {})
    report = eval_report.get("classification_report", {})

    row = {
        "dataset_name": str(eval_report.get("dataset_name", "unknown.csv")),
        "dataset_path": str(eval_report.get("dataset_path", "")),
        "evaluated_at": str(eval_report.get("evaluated_at", "")),
        "total_samples": int(eval_report.get("total_samples", 0)),
        "features_matched": int(eval_report.get("features_matched", 31)),
        "total_features_required": int(eval_report.get("total_features_required", 31)),
        "accuracy": float(summary.get("accuracy", 0.0)),
        "precision": float(summary.get("precision", 0.0)),
        "recall": float(summary.get("recall", 0.0)),
        "f1_score": float(summary.get("f1_score", 0.0)),
        "confusion_matrix": json.dumps(cm),
        "per_class_metrics": json.dumps(per_class),
        "classification_report": json.dumps(report),
        "status": "completed",
    }

    sql = """
    INSERT INTO ml_test_runs (
        dataset_name, dataset_path, evaluated_at, total_samples,
        features_matched, total_features_required, accuracy, precision,
        recall, f1_score, confusion_matrix, per_class_metrics,
        classification_report, status
    ) VALUES (
        :dataset_name, :dataset_path, :evaluated_at, :total_samples,
        :features_matched, :total_features_required, :accuracy, :precision,
        :recall, :f1_score, :confusion_matrix, :per_class_metrics,
        :classification_report, :status
    );
    """

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(sql, row)
        conn.commit()
        return cursor.lastrowid


def get_ml_test_runs() -> list[dict]:
    """Retrieve list of past ML test runs."""
    if not DB_PATH.exists():
        return []

    sql = """
    SELECT
        id, dataset_name, dataset_path, evaluated_at, total_samples,
        features_matched, total_features_required, accuracy, precision,
        recall, f1_score, confusion_matrix, per_class_metrics,
        classification_report, status
    FROM ml_test_runs
    ORDER BY id DESC;
    """

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql)
        rows = []
        for r in cursor.fetchall():
            d = dict(r)
            try:
                d["confusion_matrix"] = json.loads(d.get("confusion_matrix") or "{}")
            except Exception:
                d["confusion_matrix"] = {}
            try:
                d["per_class_metrics"] = json.loads(d.get("per_class_metrics") or "{}")
            except Exception:
                d["per_class_metrics"] = {}
            try:
                d["classification_report"] = json.loads(d.get("classification_report") or "{}")
            except Exception:
                d["classification_report"] = {}
            rows.append(d)
        return rows


def get_ml_test_run_by_id(run_id: int) -> dict | None:
    """Retrieve specific ML test run by ID."""
    if not DB_PATH.exists():
        return None

    sql = """
    SELECT
        id, dataset_name, dataset_path, evaluated_at, total_samples,
        features_matched, total_features_required, accuracy, precision,
        recall, f1_score, confusion_matrix, per_class_metrics,
        classification_report, status
    FROM ml_test_runs
    WHERE id = ?;
    """

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql, (run_id,))
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["confusion_matrix"] = json.loads(d.get("confusion_matrix") or "{}")
        except Exception:
            d["confusion_matrix"] = {}
        try:
            d["per_class_metrics"] = json.loads(d.get("per_class_metrics") or "{}")
        except Exception:
            d["per_class_metrics"] = {}
        try:
            d["classification_report"] = json.loads(d.get("classification_report") or "{}")
        except Exception:
            d["classification_report"] = {}
        return d


def create_targeted_analysis_job(job: dict) -> str:
    """Insert a new targeted analysis job record."""
    initialize_database()
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    analysis_id = job.get("analysis_id") or str(uuid.uuid4())
    row = {
        "analysis_id": analysis_id,
        "bssid": job["bssid"].upper(),
        "ssid": job.get("ssid", ""),
        "channel": int(job["channel"]),
        "interface": job.get("interface"),
        "monitor_interface": job.get("monitor_interface"),
        "duration_seconds": float(job.get("duration_seconds", 10.0)),
        "status": job.get("status", "QUEUED"),
        "phase": job.get("phase", "Initializing"),
        "scanner_was_running": 1 if job.get("scanner_was_running") else 0,
        "created_at": job.get("created_at") or now_str,
        "updated_at": job.get("updated_at") or now_str,
        "completed_at": job.get("completed_at"),
        "error_message": job.get("error_message"),
        "result_json": json.dumps(job["result_json"]) if isinstance(job.get("result_json"), (dict, list)) else job.get("result_json"),
        "cleanup_status": job.get("cleanup_status"),
        "cleanup_error": job.get("cleanup_error"),
    }
    sql = """
    INSERT OR REPLACE INTO targeted_analysis_jobs (
        analysis_id, bssid, ssid, channel, interface, monitor_interface,
        duration_seconds, status, phase, scanner_was_running,
        created_at, updated_at, completed_at, error_message, result_json,
        cleanup_status, cleanup_error
    ) VALUES (
        :analysis_id, :bssid, :ssid, :channel, :interface, :monitor_interface,
        :duration_seconds, :status, :phase, :scanner_was_running,
        :created_at, :updated_at, :completed_at, :error_message, :result_json,
        :cleanup_status, :cleanup_error
    );
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, row)
        conn.commit()
    return analysis_id


def update_targeted_analysis_job(analysis_id: str, updates: dict) -> None:
    """Update fields of an existing targeted analysis job."""
    if not DB_PATH.exists():
        return
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    fields = []
    values = []
    for k, v in updates.items():
        if k in ("result", "result_json") and isinstance(v, (dict, list)):
            fields.append("result_json = ?")
            values.append(json.dumps(v))
        elif k != "result":
            fields.append(f"{k} = ?")
            values.append(v)
    if not fields:
        return
    fields.append("updated_at = ?")
    values.append(now_str)
    values.append(analysis_id)
    sql = f"UPDATE targeted_analysis_jobs SET {', '.join(fields)} WHERE analysis_id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, values)
        conn.commit()


def _parse_job_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    if d.get("result_json"):
        try:
            d["result"] = json.loads(d["result_json"])
        except Exception:
            d["result"] = None
    else:
        d["result"] = None
    return d


def get_targeted_analysis_job(analysis_id: str) -> dict | None:
    """Retrieve job details by analysis_id."""
    if not DB_PATH.exists():
        return None
    sql = "SELECT * FROM targeted_analysis_jobs WHERE analysis_id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (analysis_id,))
        row = cur.fetchone()
        if not row:
            return None
        return _parse_job_row(row)


def get_active_targeted_analysis_job() -> dict | None:
    """Retrieve the current active job if one is running or queued."""
    if not DB_PATH.exists():
        return None
    sql = """
    SELECT * FROM targeted_analysis_jobs
    WHERE status IN ('QUEUED', 'STARTING', 'CAPTURING', 'ANALYZING')
    ORDER BY created_at DESC LIMIT 1;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        row = cur.fetchone()
        if not row:
            return None
        return _parse_job_row(row)


def get_stale_targeted_analysis_jobs(timeout_seconds: float = 60.0) -> list[dict]:
    """Retrieve active jobs that have not been updated within timeout_seconds."""
    if not DB_PATH.exists():
        return []
    sql = """
    SELECT * FROM targeted_analysis_jobs
    WHERE status IN ('QUEUED', 'STARTING', 'CAPTURING', 'ANALYZING');
    """
    stale_jobs = []
    now = datetime.datetime.now(datetime.timezone.utc)
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        for r in cur.fetchall():
            job = _parse_job_row(r)
            try:
                updated_at_str = job["updated_at"].replace("Z", "+00:00")
                updated_time = datetime.datetime.fromisoformat(updated_at_str)
                if (now - updated_time).total_seconds() > timeout_seconds:
                    stale_jobs.append(job)
            except Exception:
                stale_jobs.append(job)
    return stale_jobs


# =========================================================================
# WIPS DEFENSE POSTURE & EMERGENCY OVERSIGHT
# =========================================================================

def get_defense_mode() -> dict:
    """Retrieve the current global WIPS defense mode and emergency stop status."""
    initialize_database()
    sql = "SELECT * FROM wips_defense_mode ORDER BY id DESC LIMIT 1;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        row = cur.fetchone()
        if not row:
            return {
                "mode": "PASSIVE_WIDS",
                "emergency_stop": False,
                "changed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "changed_by": "system",
                "reason": "Default fallback",
            }
        return {
            "id": row["id"],
            "mode": row["mode"],
            "emergency_stop": bool(row["emergency_stop"]),
            "changed_at": row["changed_at"],
            "changed_by": row["changed_by"],
            "reason": row["reason"] or "",
        }


def update_defense_mode(mode: str, emergency_stop: int, user: str, reason: str = "") -> dict:
    """Update defense posture or emergency stop flag and record history."""
    initialize_database()
    valid_modes = {"PASSIVE_WIDS", "SUPERVISED_WIPS"}
    if mode not in valid_modes:
        raise ValueError(f"Invalid mode '{mode}'. Allowed modes: {sorted(valid_modes)}")
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    INSERT INTO wips_defense_mode (mode, emergency_stop, changed_at, changed_by, reason)
    VALUES (?, ?, ?, ?, ?);
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (mode, int(bool(emergency_stop)), now_iso, user, reason))
        conn.commit()
    return get_defense_mode()


def get_defense_mode_history(limit: int = 10) -> list[dict]:
    """Retrieve recent defense mode transition history."""
    initialize_database()
    sql = "SELECT * FROM wips_defense_mode ORDER BY id DESC LIMIT ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (limit,))
        return [
            {
                "id": r["id"],
                "mode": r["mode"],
                "emergency_stop": bool(r["emergency_stop"]),
                "changed_at": r["changed_at"],
                "changed_by": r["changed_by"],
                "reason": r["reason"] or "",
            }
            for r in cur.fetchall()
        ]


# =========================================================================
# NETWORK IDENTITY & TRUST MATRIX
# =========================================================================

VALID_TRUST_TIERS = {"SANCTIONED_CORP", "AUTHORIZED_GUEST", "KNOWN_NEIGHBOR", "CONFIRMED_ROGUE", "UNCLASSIFIED"}
VALID_VERIFICATION_STATUSES = {"VERIFIED", "PENDING_REVIEW", "UNVERIFIED"}


def get_network_identities(trust_tier: str | None = None, search: str | None = None) -> list[dict]:
    """List network identities with optional trust tier and text search filtering."""
    initialize_database()
    query = "SELECT * FROM network_identities WHERE 1=1"
    params = []
    if trust_tier and trust_tier.upper() != "ALL":
        query += " AND trust_tier = ?"
        params.append(trust_tier.upper())
    if search and search.strip():
        q = f"%{search.strip().lower()}%"
        query += " AND (lower(bssid) LIKE ? OR lower(ssid) LIKE ? OR lower(organization) LIKE ? OR lower(location_zone) LIKE ?)"
        params.extend([q, q, q, q])
    query += " ORDER BY updated_at DESC;"

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(query, params)
        return [dict(r) for r in cur.fetchall()]


def get_network_identity_by_bssid(bssid: str) -> dict | None:
    """Retrieve network identity by MAC / BSSID."""
    initialize_database()
    clean_bssid = bssid.strip().lower()
    sql = "SELECT * FROM network_identities WHERE lower(bssid) = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (clean_bssid,))
        row = cur.fetchone()
        return dict(row) if row else None


def upsert_network_identity(data: dict, user: str = "admin") -> dict:
    """Create or update a network identity in the trust registry."""
    initialize_database()
    raw_bssid = data.get("bssid", "").strip().lower()
    raw_ssid = data.get("ssid", "").strip()
    if not raw_bssid:
        raise ValueError("BSSID is required.")
    if not raw_ssid:
        raise ValueError("SSID is required.")

    trust_tier = data.get("trust_tier", "UNCLASSIFIED").strip().upper()
    if trust_tier not in VALID_TRUST_TIERS:
        raise ValueError(f"Invalid trust_tier '{trust_tier}'. Allowed: {sorted(VALID_TRUST_TIERS)}")

    verification_status = data.get("verification_status", "UNVERIFIED").strip().upper()
    if verification_status not in VALID_VERIFICATION_STATUSES:
        raise ValueError(f"Invalid verification_status '{verification_status}'.")

    organization = data.get("organization", "").strip() or None
    location_zone = data.get("location_zone", "").strip() or None
    notes = data.get("notes", "").strip() or None
    last_observed = data.get("last_observed", "") or None
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    sql = """
    INSERT INTO network_identities (
        bssid, ssid, trust_tier, organization, location_zone,
        verification_status, last_observed, notes, updated_by, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(bssid) DO UPDATE SET
        ssid = excluded.ssid,
        trust_tier = excluded.trust_tier,
        organization = COALESCE(excluded.organization, network_identities.organization),
        location_zone = COALESCE(excluded.location_zone, network_identities.location_zone),
        verification_status = excluded.verification_status,
        last_observed = COALESCE(excluded.last_observed, network_identities.last_observed),
        notes = COALESCE(excluded.notes, network_identities.notes),
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (
            raw_bssid, raw_ssid, trust_tier, organization, location_zone,
            verification_status, last_observed, notes, user, now_iso
        ))
        conn.commit()

    return get_network_identity_by_bssid(raw_bssid)


def delete_network_identity(bssid: str) -> bool:
    """Remove a network identity from the registry."""
    initialize_database()
    clean_bssid = bssid.strip().lower()
    sql = "DELETE FROM network_identities WHERE lower(bssid) = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (clean_bssid,))
        conn.commit()
        return cur.rowcount > 0


# =========================================================================
# AIRSPACE SECURITY POLICY ENGINE
# =========================================================================

VALID_POLICY_CATEGORIES = {
    "UNAUTHORIZED_AP",
    "SSID_IMPERSONATION",
    "ENCRYPTION_BASELINE",
    "WIRELESS_ANOMALY",
    "TRUST_CLASSIFICATION",
}
VALID_EVALUATION_MODES = {"AUDIT_ONLY", "SUPERVISED"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def get_wips_policies(category: str | None = None) -> list[dict]:
    """Retrieve all registered security policies."""
    initialize_database()
    query = "SELECT * FROM wips_policies WHERE 1=1"
    params = []
    if category and category.upper() != "ALL":
        query += " AND category = ?"
        params.append(category.upper())
    query += " ORDER BY policy_id ASC;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(query, params)
        policies = []
        for r in cur.fetchall():
            p = dict(r)
            p["enabled"] = bool(p["enabled"])
            try:
                p["conditions"] = json.loads(p.get("conditions_json") or "{}")
            except Exception:
                p["conditions"] = {}
            policies.append(p)
        return policies


def get_wips_policy_by_id(policy_id: str) -> dict | None:
    """Retrieve policy by policy_id."""
    initialize_database()
    sql = "SELECT * FROM wips_policies WHERE policy_id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (policy_id,))
        row = cur.fetchone()
        if not row:
            return None
        p = dict(row)
        p["enabled"] = bool(p["enabled"])
        try:
            p["conditions"] = json.loads(p.get("conditions_json") or "{}")
        except Exception:
            p["conditions"] = {}
        return p


def create_wips_policy(data: dict, user: str = "admin") -> dict:
    """Register a new airspace security policy."""
    initialize_database()
    policy_id = data.get("policy_id", "").strip().upper()
    name = data.get("name", "").strip()
    category = data.get("category", "").strip().upper()
    description = data.get("description", "").strip()
    evaluation_mode = data.get("evaluation_mode", "AUDIT_ONLY").strip().upper()
    severity = data.get("severity", "High").strip().capitalize()
    scope = data.get("scope", "ALL_NETWORKS").strip().upper()
    enabled = int(bool(data.get("enabled", True)))
    conditions_dict = data.get("conditions", {})
    conditions_json = json.dumps(conditions_dict) if isinstance(conditions_dict, dict) else "{}"

    if not policy_id:
        raise ValueError("policy_id is required.")
    if not name:
        raise ValueError("policy name is required.")
    if category not in VALID_POLICY_CATEGORIES:
        raise ValueError(f"Invalid category '{category}'. Allowed: {sorted(VALID_POLICY_CATEGORIES)}")
    if evaluation_mode not in VALID_EVALUATION_MODES:
        raise ValueError(f"Invalid evaluation_mode '{evaluation_mode}'.")
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'.")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    INSERT INTO wips_policies (
        policy_id, name, description, category, enabled,
        evaluation_mode, severity, scope, conditions_json,
        created_at, updated_at, modified_by
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (
            policy_id, name, description, category, enabled,
            evaluation_mode, severity, scope, conditions_json,
            now_iso, now_iso, user
        ))
        conn.commit()
    return get_wips_policy_by_id(policy_id)


def update_wips_policy(policy_id: str, updates: dict, user: str = "admin") -> dict | None:
    """Modify an existing security policy."""
    initialize_database()
    existing = get_wips_policy_by_id(policy_id)
    if not existing:
        return None

    name = updates.get("name", existing["name"]).strip()
    description = updates.get("description", existing["description"]).strip()
    category = updates.get("category", existing["category"]).strip().upper()
    evaluation_mode = updates.get("evaluation_mode", existing["evaluation_mode"]).strip().upper()
    severity = updates.get("severity", existing["severity"]).strip().capitalize()
    scope = updates.get("scope", existing["scope"]).strip().upper()
    enabled = int(bool(updates.get("enabled", existing["enabled"])))

    conditions_dict = updates.get("conditions", existing.get("conditions", {}))
    conditions_json = json.dumps(conditions_dict) if isinstance(conditions_dict, dict) else existing.get("conditions_json", "{}")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    UPDATE wips_policies SET
        name = ?, description = ?, category = ?, enabled = ?,
        evaluation_mode = ?, severity = ?, scope = ?,
        conditions_json = ?, updated_at = ?, modified_by = ?
    WHERE policy_id = ?;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (
            name, description, category, enabled,
            evaluation_mode, severity, scope,
            conditions_json, now_iso, user, policy_id
        ))
        conn.commit()
    return get_wips_policy_by_id(policy_id)


def delete_wips_policy(policy_id: str) -> bool:
    """Delete a custom policy (rejects deleting core seeds POL-01 through POL-05)."""
    initialize_database()
    if policy_id in {"POL-01", "POL-02", "POL-03", "POL-04", "POL-05"}:
        raise ValueError(f"Core baseline policy '{policy_id}' cannot be deleted. You may disable it instead.")
    sql = "DELETE FROM wips_policies WHERE policy_id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (policy_id,))
        conn.commit()
        return cur.rowcount > 0


# =========================================================================
# THREAT RESPONSE & CONTAINMENT GOVERNANCE
# =========================================================================

VALID_RESPONSE_STATES = {
    "PENDING", "APPROVED", "REJECTED", "CANCELLED",
    "EXPIRED", "IN_PROGRESS", "COMPLETED", "TERMINATED", "FAILED"
}


def get_response_requests(status: str | None = None) -> list[dict]:
    """Retrieve response queue requests with optional status filtering."""
    initialize_database()
    query = "SELECT * FROM wips_response_requests WHERE 1=1"
    params = []
    if status and status.upper() != "ALL":
        query += " AND status = ?"
        params.append(status.upper())
    query += " ORDER BY requested_at DESC;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(query, params)
        return [dict(r) for r in cur.fetchall()]


def get_response_request_by_id(request_id: int) -> dict | None:
    """Retrieve response request by integer ID."""
    initialize_database()
    sql = "SELECT * FROM wips_response_requests WHERE id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (request_id,))
        row = cur.fetchone()
        return dict(row) if row else None


def create_response_request(data: dict) -> int:
    """Enqueue a new threat response request for administrator review."""
    initialize_database()
    target_bssid = data.get("target_bssid", "").strip().lower()
    target_ssid = data.get("target_ssid", "").strip()
    triggering_policy = data.get("triggering_policy", "POL-01").strip()
    reason = data.get("reason", "").strip()
    risk_level = data.get("risk_level", "High").strip().capitalize()
    incident_id = data.get("incident_id")
    response_method = data.get("response_method", "INFRASTRUCTURE_MAC_BLACKLIST").strip()

    if not target_bssid:
        raise ValueError("target_bssid is required.")
    if not reason:
        raise ValueError("reason is required.")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    INSERT INTO wips_response_requests (
        incident_id, target_bssid, target_ssid, triggering_policy,
        reason, risk_level, status, requested_at, response_method
    ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?);
    """
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (
            incident_id, target_bssid, target_ssid, triggering_policy,
            reason, risk_level, now_iso, response_method
        ))
        conn.commit()
        return cur.lastrowid


def update_response_request_status(
    request_id: int,
    status: str,
    user: str,
    review_notes: str = "",
    authorized_scope: str = ""
) -> dict | None:
    """Process approval, rejection, or cancellation of a response request."""
    initialize_database()
    clean_status = status.strip().upper()
    if clean_status not in VALID_RESPONSE_STATES:
        raise ValueError(f"Invalid status '{clean_status}'. Allowed: {sorted(VALID_RESPONSE_STATES)}")

    req = get_response_request_by_id(request_id)
    if not req:
        return None

    # Safeguard: Validate against Emergency Stop
    defense = get_defense_mode()
    if defense.get("emergency_stop") and clean_status in {"APPROVED", "IN_PROGRESS"}:
        raise ValueError("Action blocked: Global Emergency Stop is currently ACTIVE. Approval is suspended.")

    # Safeguard: Validate against Sanctioned Corporate Network
    target_bssid = req["target_bssid"].lower()
    identity = get_network_identity_by_bssid(target_bssid)
    if identity and identity.get("trust_tier") == "SANCTIONED_CORP" and clean_status in {"APPROVED", "IN_PROGRESS"}:
        raise ValueError(
            f"Action blocked: Target {target_bssid} is registered as SANCTIONED_CORP. "
            "Defensive containment cannot be targeted against authorized enterprise assets."
        )

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    UPDATE wips_response_requests SET
        status = ?, reviewed_at = ?, reviewed_by = ?,
        review_notes = ?, authorized_scope = ?
    WHERE id = ?;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (clean_status, now_iso, user, review_notes, authorized_scope, request_id))
        conn.commit()

    return get_response_request_by_id(request_id)


def get_active_responses() -> list[dict]:
    """Retrieve active and recent defensive response operations."""
    initialize_database()
    sql = "SELECT * FROM wips_active_responses ORDER BY started_at DESC LIMIT 50;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        return [dict(r) for r in cur.fetchall()]


def create_active_response(data: dict, user: str = "admin") -> int:
    """Instantiate an active response operation once approved."""
    initialize_database()
    request_id = data.get("request_id")
    target_bssid = data.get("target_bssid", "").strip().lower()
    target_ssid = data.get("target_ssid", "").strip()
    response_method = data.get("response_method", "INFRASTRUCTURE_MAC_BLACKLIST")
    authorized_scope = data.get("authorized_scope", "BSSID_ONLY")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    INSERT INTO wips_active_responses (
        request_id, target_bssid, target_ssid, response_method,
        authorized_scope, initiated_by, started_at, state
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'IN_PROGRESS');
    """
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (
            request_id, target_bssid, target_ssid, response_method,
            authorized_scope, user, now_iso
        ))
        conn.commit()
        return cur.lastrowid


def terminate_active_response(operation_id: int, user: str, reason: str = "") -> dict | None:
    """Terminate an individual running defensive response operation."""
    initialize_database()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sql = """
    UPDATE wips_active_responses SET
        state = 'TERMINATED', terminated_at = ?, terminated_by = ?,
        result_summary = ?
    WHERE id = ? AND state = 'IN_PROGRESS';
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (now_iso, user, reason or "Manually terminated by administrator", operation_id))
        conn.commit()

    sql_get = "SELECT * FROM wips_active_responses WHERE id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql_get, (operation_id,))
        row = cur.fetchone()
        return dict(row) if row else None


def terminate_all_active_responses(user: str, reason: str = "Emergency Stop triggered") -> tuple[int, int]:
    """Halt all in-progress responses and cancel all pending requests (used by Emergency Stop)."""
    initialize_database()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        cur1 = conn.execute("""
            UPDATE wips_active_responses SET
                state = 'TERMINATED', terminated_at = ?, terminated_by = ?,
                result_summary = ?
            WHERE state = 'IN_PROGRESS';
        """, (now_iso, user, reason))
        terminated_count = cur1.rowcount

        cur2 = conn.execute("""
            UPDATE wips_response_requests SET
                status = 'CANCELLED', reviewed_at = ?, reviewed_by = ?,
                review_notes = ?
            WHERE status = 'PENDING';
        """, (now_iso, user, reason))
        cancelled_count = cur2.rowcount
        conn.commit()

    return terminated_count, cancelled_count


# =========================================================================
# ADMINISTRATIVE AUDIT LOGGING
# =========================================================================

def create_audit_log(
    actor: str,
    role: str,
    action: str,
    target_entity: str,
    details: dict | str = None,
    ip_address: str = "127.0.0.1"
) -> int:
    """Append an immutable entry to the administrative security audit trail."""
    initialize_database()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    details_str = json.dumps(details) if isinstance(details, (dict, list)) else str(details or "")

    sql = """
    INSERT INTO admin_audit_logs (
        timestamp, actor, role, action, target_entity, details_json, ip_address
    ) VALUES (?, ?, ?, ?, ?, ?, ?);
    """
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (now_iso, actor, role, action, target_entity, details_str, ip_address))
        conn.commit()
        return cur.lastrowid


def get_audit_logs(
    limit: int = 100,
    action: str | None = None,
    actor: str | None = None,
    from_date: str | None = None
) -> list[dict]:
    """Retrieve audit trail entries with optional filtering."""
    initialize_database()
    query = "SELECT * FROM admin_audit_logs WHERE 1=1"
    params = []
    if action and action.upper() != "ALL":
        query += " AND action = ?"
        params.append(action.upper())
    if actor and actor.strip():
        query += " AND lower(actor) = ?"
        params.append(actor.strip().lower())
    if from_date and from_date.strip():
        query += " AND timestamp >= ?"
        params.append(from_date.strip())
    query += " ORDER BY id DESC LIMIT ?;"
    params.append(limit)

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(query, params)
        logs = []
        for r in cur.fetchall():
            item = dict(r)
            try:
                item["details"] = json.loads(item.get("details_json") or "{}")
            except Exception:
                item["details"] = item.get("details_json") or ""
            logs.append(item)
        return logs


# =========================================================================
# SYSTEM SETTINGS & DATA RETENTION
# =========================================================================

def get_system_setting(key: str, default: dict | None = None) -> dict:
    """Retrieve parsed JSON system setting."""
    initialize_database()
    sql = "SELECT value_json FROM system_settings WHERE key = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (key,))
        row = cur.fetchone()
        if not row:
            return default or {}
        try:
            return json.loads(row[0])
        except Exception:
            return default or {}


def set_system_setting(key: str, value: dict, user: str = "admin") -> None:
    """Persist JSON system setting."""
    initialize_database()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    value_json = json.dumps(value)
    sql = """
    INSERT INTO system_settings (key, value_json, updated_at, updated_by)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
        value_json = excluded.value_json,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (key, value_json, now_iso, user))
        conn.commit()


# =========================================================================
# SYSTEM MAINTENANCE & STORAGE INTEGRITY
# =========================================================================

def check_database_integrity() -> str:
    """Run SQLite PRAGMA integrity_check."""
    initialize_database()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute("PRAGMA integrity_check;")
        res = cur.fetchone()
        return res[0] if res else "unknown"


def vacuum_database() -> None:
    """Execute SQLite VACUUM to reclaim deleted page storage."""
    initialize_database()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("VACUUM;")


def preview_data_cleanup(retention_settings: dict) -> dict:
    """Calculate how many rows/files would be cleaned up without deleting them."""
    initialize_database()
    now = datetime.datetime.now(datetime.timezone.utc)
    inc_days = int(retention_settings.get("incidents_days", 30))
    pcap_days = int(retention_settings.get("pcaps_days", 30))
    audit_days = int(retention_settings.get("audit_logs_days", 90))

    cutoff_inc = (now - datetime.timedelta(days=inc_days)).isoformat()
    cutoff_pcap = (now - datetime.timedelta(days=pcap_days)).isoformat()
    cutoff_audit = (now - datetime.timedelta(days=audit_days)).isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        c_inc = conn.execute("SELECT count(*) FROM incidents WHERE created_at < ?;", (cutoff_inc,)).fetchone()[0]
        c_pcap = conn.execute("SELECT count(*) FROM pcap_analyses WHERE created_at < ?;", (cutoff_pcap,)).fetchone()[0]
        c_audit = conn.execute("SELECT count(*) FROM admin_audit_logs WHERE timestamp < ?;", (cutoff_audit,)).fetchone()[0]

    return {
        "eligible_incidents": c_inc,
        "eligible_pcap_analyses": c_pcap,
        "eligible_audit_logs": c_audit,
        "cutoffs": {
            "incidents_cutoff": cutoff_inc,
            "pcaps_cutoff": cutoff_pcap,
            "audit_logs_cutoff": cutoff_audit,
        }
    }


def execute_data_cleanup(retention_settings: dict, options: dict) -> dict:
    """Execute verified cleanup based on confirmed administrator options."""
    initialize_database()
    now = datetime.datetime.now(datetime.timezone.utc)
    results = {"purged_incidents": 0, "purged_pcaps": 0, "purged_audit_logs": 0}

    with sqlite3.connect(DB_PATH) as conn:
        if options.get("purge_incidents"):
            inc_days = int(retention_settings.get("incidents_days", 30))
            cutoff = (now - datetime.timedelta(days=inc_days)).isoformat()
            cur = conn.execute("DELETE FROM incidents WHERE created_at < ?;", (cutoff,))
            results["purged_incidents"] = cur.rowcount

        if options.get("purge_pcaps"):
            pcap_days = int(retention_settings.get("pcaps_days", 30))
            cutoff = (now - datetime.timedelta(days=pcap_days)).isoformat()
            cur = conn.execute("DELETE FROM pcap_analyses WHERE created_at < ?;", (cutoff,))
            results["purged_pcaps"] = cur.rowcount

        if options.get("purge_audit_logs"):
            audit_days = int(retention_settings.get("audit_logs_days", 90))
            cutoff = (now - datetime.timedelta(days=audit_days)).isoformat()
            cur = conn.execute("DELETE FROM admin_audit_logs WHERE timestamp < ?;", (cutoff,))
            results["purged_audit_logs"] = cur.rowcount

        conn.commit()

    return results
