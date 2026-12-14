"""SQLite-backed scheduled domain monitoring with deterministic status-gated rules."""
from contextlib import contextmanager
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from analysis.compare import compare, make_snapshot

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "monitoring.db"
MAX_SNAPSHOTS_PER_MONITOR = 20
EXPIRY_WARNING_DAYS = 14
CHANGE_STATES = {"changed", "added", "removed"}
INCOMPLETE_STATES = {"unavailable", "partially_comparable"}


def _utc_now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _format_value(value):
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) if value else "none"
    if value is None or value == "":
        return "none"
    return str(value)


def _field(comparison, category, name):
    return ((comparison.get("categories") or {}).get(category) or {}).get("fields", {}).get(name) or {}


def _is_cloudflare_churn(comparison):
    cdn_field = _field(comparison, "web_delivery", "cdn_provider")
    ns_field = _field(comparison, "domain_control", "nameservers")
    dmarc_policy = _field(comparison, "email_infrastructure", "dmarc_policy")
    dmarc_enabled = _field(comparison, "email_infrastructure", "dmarc_enabled")

    if cdn_field.get("state") != "unchanged" or cdn_field.get("new") != "Cloudflare":
        return False
    if ns_field.get("state") in CHANGE_STATES:
        return False
    if dmarc_policy.get("state") in CHANGE_STATES or dmarc_enabled.get("state") in CHANGE_STATES:
        return False
    return True


def evaluate_monitor_diff(old_snapshot, new_snapshot, new_scan=None):
    """Evaluate two snapshots with deterministic status-gated if-else alert rules."""
    comparison = compare(old_snapshot, new_snapshot)
    if not comparison.get("comparable"):
        return {
            "comparable": False,
            "reason": comparison.get("reason", "Snapshots cannot be compared"),
            "alerts": [],
            "suppressed": [],
            "withheld": [],
        }

    withheld = []
    for category, details in (comparison.get("categories") or {}).items():
        for name, item in (details.get("fields") or {}).items():
            if item.get("state") in INCOMPLETE_STATES:
                withheld.append({"category": category, "field": name, "state": item["state"]})

    alerts = []
    suppressed = []

    dmarc_policy = _field(comparison, "email_infrastructure", "dmarc_policy")
    dmarc_enabled = _field(comparison, "email_infrastructure", "dmarc_enabled")
    if dmarc_policy.get("state") in CHANGE_STATES:
        alerts.append({
            "severity": "high",
            "rule": "dmarc_change",
            "title": "DMARC policy changed",
            "detail": f"dmarc_policy {dmarc_policy['state']}: {_format_value(dmarc_policy.get('old'))} -> {_format_value(dmarc_policy.get('new'))}",
        })
    elif dmarc_enabled.get("state") in CHANGE_STATES:
        alerts.append({
            "severity": "high",
            "rule": "dmarc_change",
            "title": "DMARC configuration changed",
            "detail": f"dmarc_enabled {dmarc_enabled['state']}: {_format_value(dmarc_enabled.get('old'))} -> {_format_value(dmarc_enabled.get('new'))}",
        })

    nameservers = _field(comparison, "domain_control", "nameservers")
    if nameservers.get("state") in CHANGE_STATES:
        alerts.append({
            "severity": "high",
            "rule": "nameservers_change",
            "title": "Authoritative nameservers changed",
            "detail": f"nameservers {nameservers['state']}: {_format_value(nameservers.get('old'))} -> {_format_value(nameservers.get('new'))}",
        })

    cert_fp = _field(comparison, "tls_identity", "certificate_fingerprint_sha256")
    if cert_fp.get("state") in CHANGE_STATES:
        alerts.append({
            "severity": "high" if cert_fp.get("state") == "removed" else "medium",
            "rule": "certificate_change",
            "title": "TLS certificate changed",
            "detail": f"certificate_fingerprint_sha256 {cert_fp['state']}: {_format_value(cert_fp.get('old'))} -> {_format_value(cert_fp.get('new'))}",
        })

    cert_expiry = _field(comparison, "tls_identity", "certificate_valid_until")
    days_left = ((new_scan or {}).get("ssl") or {}).get("days_until_expiry")
    if (
        isinstance(days_left, (int, float))
        and days_left <= EXPIRY_WARNING_DAYS
        and cert_expiry.get("new_status") == "complete"
    ):
        alerts.append({
            "severity": "high",
            "rule": "certificate_expiring",
            "title": "TLS certificate expiring soon",
            "detail": f"TLS certificate expires in {days_left} days ({_format_value(cert_expiry.get('new'))}).",
        })

    cdn_field = _field(comparison, "web_delivery", "cdn_provider")
    ipv4 = _field(comparison, "web_delivery", "ipv4_addresses")
    ipv6 = _field(comparison, "web_delivery", "ipv6_addresses")
    ip_changed_fields = [
        name
        for name, field in (("ipv4_addresses", ipv4), ("ipv6_addresses", ipv6))
        if field.get("state") in CHANGE_STATES
    ]

    if cdn_field.get("state") in CHANGE_STATES:
        alerts.append({
            "severity": "high",
            "rule": "cdn_change",
            "title": "CDN provider changed",
            "detail": f"cdn_provider {cdn_field['state']}: {_format_value(cdn_field.get('old'))} -> {_format_value(cdn_field.get('new'))}",
        })
    elif ip_changed_fields:
        if _is_cloudflare_churn(comparison):
            suppressed.append({
                "rule": "cdn_ip_churn",
                "fields": ip_changed_fields,
                "reason": "Cloudflare CDN, nameservers, and DMARC remained stable during edge IP rotation.",
            })
        else:
            alerts.append({
                "severity": "medium",
                "rule": "origin_address_change",
                "title": "Resolved IP addresses changed",
                "detail": f"Changed IP fields outside Cloudflare stability checks: {', '.join(ip_changed_fields)}.",
            })

    return {
        "comparable": True,
        "comparison": comparison,
        "alerts": alerts,
        "suppressed": suppressed,
        "withheld": withheld,
    }


class MonitorStore:
    """Thread-safe SQLite repository for domain monitors, snapshots, checks, and alerts."""

    def __init__(self, db_path=DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self):
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL UNIQUE,
                    interval_minutes INTEGER NOT NULL DEFAULT 60,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_checked_at TEXT,
                    next_check_at TEXT NOT NULL,
                    last_status TEXT NOT NULL DEFAULT 'pending',
                    last_error TEXT,
                    last_content_hash TEXT
                );
                CREATE TABLE IF NOT EXISTS monitor_snapshots (
                    id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
                    captured_at TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_monitor_snapshots_lookup
                    ON monitor_snapshots(monitor_id, captured_at DESC);
                CREATE TABLE IF NOT EXISTS monitor_checks (
                    id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
                    checked_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    withheld_count INTEGER NOT NULL DEFAULT 0,
                    suppressed_count INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_monitor_checks_lookup
                    ON monitor_checks(monitor_id, checked_at DESC);
                CREATE TABLE IF NOT EXISTS monitor_alerts (
                    id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
                    domain TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_monitor_alerts_lookup
                    ON monitor_alerts(created_at DESC);
                """
            )

    def add_monitor(self, domain, interval_minutes=60):
        now = _iso(_utc_now())
        interval = max(5, min(10080, int(interval_minutes)))
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM monitors WHERE domain = ?", (domain,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE monitors SET interval_minutes = ?, enabled = 1 WHERE id = ?",
                    (interval, existing["id"]),
                )
                row = conn.execute("SELECT * FROM monitors WHERE id = ?", (existing["id"],)).fetchone()
                return self._monitor_dict(row)

            monitor_id = uuid.uuid4().hex[:12]
            conn.execute(
                """
                INSERT INTO monitors (id, domain, interval_minutes, enabled, created_at, next_check_at)
                VALUES (?, ?, ?, 1, ?, ?)
                """,
                (monitor_id, domain, interval, now, now),
            )
            row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            return self._monitor_dict(row)

    def delete_monitor(self, monitor_id):
        with self._lock, self._connect() as conn:
            cursor = conn.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
            return cursor.rowcount > 0

    def get_monitor(self, monitor_id):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            return self._monitor_dict(row) if row else None

    def acknowledge_alert(self, alert_id):
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE monitor_alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
            row = conn.execute("SELECT * FROM monitor_alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._alert_dict(row) if row else None

    def list_state(self):
        with self._lock, self._connect() as conn:
            monitors = [
                self._monitor_dict(row)
                for row in conn.execute("SELECT * FROM monitors ORDER BY created_at DESC").fetchall()
            ]
            alerts = [
                self._alert_dict(row)
                for row in conn.execute("SELECT * FROM monitor_alerts ORDER BY created_at DESC LIMIT 100").fetchall()
            ]
            checks = [
                dict(row)
                for row in conn.execute("SELECT * FROM monitor_checks ORDER BY checked_at DESC LIMIT 50").fetchall()
            ]
            return {"monitors": monitors, "alerts": alerts, "checks": checks}

    def run_monitor_check(self, monitor_id, scan_fn):
        monitor = self.get_monitor(monitor_id)
        if not monitor:
            return None

        now_dt = _utc_now()
        now = _iso(now_dt)
        next_at = _iso(now_dt + timedelta(minutes=monitor["interval_minutes"]))

        try:
            scan = scan_fn(monitor["domain"])
            snapshot = make_snapshot(scan, captured_at=now)
        except Exception as exc:
            error_msg = str(exc) or "Monitor scan failed"
            with self._lock, self._connect() as conn:
                conn.execute(
                    "UPDATE monitors SET last_checked_at = ?, next_check_at = ?, last_status = 'error', last_error = ? WHERE id = ?",
                    (now, next_at, error_msg, monitor_id),
                )
                conn.execute(
                    "INSERT INTO monitor_checks (id, monitor_id, checked_at, status, summary) VALUES (?, ?, ?, 'error', ?)",
                    (uuid.uuid4().hex[:12], monitor_id, now, error_msg),
                )
            return {
                "monitor_id": monitor_id,
                "domain": monitor["domain"],
                "checked_at": now,
                "status": "error",
                "summary": error_msg,
                "withheld_count": 0,
                "suppressed_count": 0,
                "alert_count": 0,
                "alerts": [],
            }

        with self._lock, self._connect() as conn:
            prev_row = conn.execute(
                "SELECT snapshot_json FROM monitor_snapshots WHERE monitor_id = ? ORDER BY captured_at DESC LIMIT 1",
                (monitor_id,),
            ).fetchone()

            if prev_row is None:
                status = "baseline"
                summary = "Initial baseline snapshot stored."
                withheld_count = 0
                suppressed_count = 0
                created_alerts = []
            else:
                prev_snapshot = json.loads(prev_row["snapshot_json"])
                outcome = evaluate_monitor_diff(prev_snapshot, snapshot, scan)
                withheld_count = len(outcome["withheld"])
                suppressed_count = len(outcome["suppressed"])
                created_alerts = []
                for alert in outcome["alerts"]:
                    alert_id = uuid.uuid4().hex[:12]
                    conn.execute(
                        """
                        INSERT INTO monitor_alerts (id, monitor_id, domain, created_at, severity, rule, title, detail, acknowledged)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (alert_id, monitor_id, monitor["domain"], now, alert["severity"], alert["rule"], alert["title"], alert["detail"]),
                    )
                    created_alerts.append({"id": alert_id, "domain": monitor["domain"], "created_at": now, **alert, "acknowledged": False})

                if created_alerts:
                    status = "alert_triggered"
                    summary = f"{len(created_alerts)} verified change alert(s) recorded."
                elif suppressed_count:
                    status = "suppressed_churn"
                    summary = "CDN edge IP rotation suppressed with no control alerts."
                elif withheld_count:
                    status = "partial_withheld"
                    summary = f"{withheld_count} incomplete field(s) withheld from comparison."
                else:
                    status = "unchanged"
                    summary = "All comparable fields matched baseline."

            conn.execute(
                "INSERT INTO monitor_snapshots (id, monitor_id, captured_at, content_hash, snapshot_json) VALUES (?, ?, ?, ?, ?)",
                (uuid.uuid4().hex[:12], monitor_id, now, snapshot["content_hash"], json.dumps(snapshot, separators=(",", ":"))),
            )
            conn.execute(
                """
                DELETE FROM monitor_snapshots WHERE id IN (
                    SELECT id FROM monitor_snapshots WHERE monitor_id = ? ORDER BY captured_at DESC LIMIT -1 OFFSET ?
                )
                """,
                (monitor_id, MAX_SNAPSHOTS_PER_MONITOR),
            )
            conn.execute(
                """
                UPDATE monitors
                SET last_checked_at = ?, next_check_at = ?, last_status = ?, last_error = NULL, last_content_hash = ?
                WHERE id = ?
                """,
                (now, next_at, status, snapshot["content_hash"], monitor_id),
            )
            check_id = uuid.uuid4().hex[:12]
            conn.execute(
                """
                INSERT INTO monitor_checks (id, monitor_id, checked_at, status, summary, withheld_count, suppressed_count, alert_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (check_id, monitor_id, now, status, summary, withheld_count, suppressed_count, len(created_alerts)),
            )

        return {
            "id": check_id,
            "monitor_id": monitor_id,
            "domain": monitor["domain"],
            "checked_at": now,
            "status": status,
            "summary": summary,
            "withheld_count": withheld_count,
            "suppressed_count": suppressed_count,
            "alert_count": len(created_alerts),
            "alerts": created_alerts,
        }

    def run_due_checks(self, scan_fn):
        now = _utc_now()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT id, next_check_at FROM monitors WHERE enabled = 1").fetchall()
        ran = []
        for row in rows:
            if _parse_iso(row["next_check_at"]) <= now:
                result = self.run_monitor_check(row["id"], scan_fn)
                if result:
                    ran.append(result)
        return ran

    @staticmethod
    def _monitor_dict(row):
        return {
            "id": row["id"],
            "domain": row["domain"],
            "interval_minutes": row["interval_minutes"],
            "enabled": bool(row["enabled"]),
            "created_at": row["created_at"],
            "last_checked_at": row["last_checked_at"],
            "next_check_at": row["next_check_at"],
            "last_status": row["last_status"],
            "last_error": row["last_error"],
            "last_content_hash": row["last_content_hash"],
        }

    @staticmethod
    def _alert_dict(row):
        return {
            "id": row["id"],
            "monitor_id": row["monitor_id"],
            "domain": row["domain"],
            "created_at": row["created_at"],
            "severity": row["severity"],
            "rule": row["rule"],
            "title": row["title"],
            "detail": row["detail"],
            "acknowledged": bool(row["acknowledged"]),
        }


class MonitorScheduler:
    """Lightweight daemon scheduler checking due monitors periodically."""

    def __init__(self, store, scan_fn, poll_seconds=30):
        self.store = store
        self.scan_fn = scan_fn
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="hosthunter-monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _loop(self):
        while not self._stop.wait(self.poll_seconds):
            try:
                self.store.run_due_checks(self.scan_fn)
            except Exception:
                pass
