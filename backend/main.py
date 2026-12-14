import ipaddress
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

if load_dotenv is not None:
    load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
    load_dotenv(Path.cwd() / ".env", override=False)

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

from modules.dns_module import dns_lookup
from modules.whois_module import whois_lookup
from modules.ssl_module import ssl_lookup
from modules.ip_module import ip_lookup
from modules.website_module import website_lookup

from modules.technology_module import technology_lookup
from modules.cdn_module import cdn_lookup
from modules.email_security_module import email_security_lookup
from modules.subdomain_module import subdomain_lookup
from analysis.ai_assistant import AiAssistantError, chat_evidence, summarize_evidence
from analysis.compare import compare, make_snapshot
from analysis.engine import build_analysis
from analysis.normalize import normalize
from monitoring import DEFAULT_DB_PATH, MonitorScheduler, MonitorStore
from utils.scan_context import ScanContext

SCHEMA_VERSION = "2"
# Kept below the frontend's 30 s request timeout so a slow collector costs
# only its own result, not the whole scan.
SCAN_DEADLINE_SECONDS = float(os.getenv("HOSTHUNTER_SCAN_DEADLINE_SECONDS", "20"))
MAX_CONCURRENT_SCANS = int(os.getenv("HOSTHUNTER_MAX_CONCURRENT_SCANS", "4"))
SCAN_QUEUE_SECONDS = 10

SCAN_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
# Nine collectors per scan, plus headroom for threads still finishing after
# a scan deadline.
COLLECTOR_POOL = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_SCANS * 9 * 2)

# Shapes the frontend already expects when a collector returns nothing.
TIMED_OUT_RESULTS = {
    "dns": {"domainexists": None, "dns": {}},
    "subdomains": {"status": "unavailable", "names": [], "returned_count": 0},
}

MONITOR_STORE = MonitorStore(os.getenv("HOSTHUNTER_MONITOR_DB_PATH") or DEFAULT_DB_PATH)
MONITOR_SCHEDULER = MonitorScheduler(
    MONITOR_STORE,
    lambda target_domain: scan(ScanRequest(domain=target_domain)),
)


@asynccontextmanager
async def lifespan(_app):
    should_run = (
        os.getenv("HOSTHUNTER_DISABLE_MONITOR_SCHEDULER", "0") != "1"
        and "unittest" not in sys.modules
    )
    if should_run:
        MONITOR_SCHEDULER.start()
    try:
        yield
    finally:
        MONITOR_SCHEDULER.stop()


app = FastAPI(lifespan=lifespan)
# uvicorn main:app --reload

_EXTRA_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("HOSTHUNTER_CORS_ORIGINS", "").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://hosthunter-recon.vercel.app",
        "https://hosthunter-biren16s-projects.vercel.app",
        *_EXTRA_CORS_ORIGINS,
    ],
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    domain:str

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value):

        value = value.strip()

        if value == "":
            raise ValueError("Domain cannot be empty")

        value = value.lower()

        if "://" not in value:
            value = "https://" + value

        parsed = urlparse(value)

        if parsed.hostname is None:
            raise ValueError("Invalid domain")

        # Prevent inputs like goo@gle.com from silently becoming gle.com
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("User information is not allowed in domain input")

        value = parsed.hostname

        # Reject IP addresses
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError("Enter a domain, not an IP address")

        # Check empty labels BEFORE IDNA conversion
        # so it gets the correct validation error
        labels = value.split(".")

        for label in labels:
            if label == "":
                raise ValueError("Domain contains empty label")

        # Convert Unicode domains to DNS-compatible ASCII
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("Invalid internationalized domain")

        # Re-split because IDNA may transform labels
        labels = value.split(".")

        if len(labels) < 2:
            raise ValueError(
                "Domain must include a TLD (e.g. example.com, not example)"
            )

        for label in labels:
            if len(label) > 63:
                raise ValueError("Domain label is too long")

            if label.startswith("-") or label.endswith("-"):
                raise ValueError(
                    "Domain label cannot start or end with a hyphen"
                )

            for char in label:
                if not (char.isalnum() or char == "-"):
                    raise ValueError("Domain contains invalid characters")

        return value


class SnapshotRequest(BaseModel):
    scan: dict
    captured_at: str | None = None

    @field_validator("scan")
    @classmethod
    def validate_scan(cls, value):
        domain = value.get("domain")
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("Scan payload must include a non-empty string domain")
        return value


class CompareRequest(BaseModel):
    first: dict
    second: dict

    @field_validator("first", "second")
    @classmethod
    def validate_snapshot(cls, value):
        domain = value.get("domain")
        captured_at = value.get("captured_at")
        normalized = value.get("normalized")
        categories = normalized.get("categories") if isinstance(normalized, dict) else None
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("Snapshot must include a non-empty string domain")
        if not isinstance(captured_at, str) or not captured_at.strip():
            raise ValueError("Snapshot must include a non-empty string captured_at")
        if not isinstance(categories, dict):
            raise ValueError("Snapshot must include normalized.categories")
        return value


class MonitorCreateRequest(BaseModel):
    domain: str
    interval_minutes: int = 60

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value):
        return ScanRequest.validate_domain(value)


class AiSummarizeRequest(BaseModel):
    scan: dict
    comparison: dict | None = None
    alerts: list[dict] | None = None


class AiChatRequest(BaseModel):
    scan: dict
    messages: list[dict]
    comparison: dict | None = None
    alerts: list[dict] | None = None


@app.get("/health")
def health():
    return {"status": "ok", "schema_version": SCHEMA_VERSION}

def _run_collectors(domain):
    """Run every collector in parallel under one scan deadline.

    A collector that is still running at the deadline is reported as timed
    out and the scan returns everything else, instead of the whole request
    outliving the browser's timeout. Its worker thread finishes in the
    background, bounded by that collector's own network timeouts.
    """
    context = ScanContext(domain)
    collectors = {
        "dns": lambda: dns_lookup(domain),
        "whois": lambda: whois_lookup(domain),
        "ssl": lambda: ssl_lookup(domain, context=context),
        "ip": lambda: ip_lookup(domain, context=context),
        "website": lambda: website_lookup(domain, context=context),
        "technology": lambda: technology_lookup(domain, context=context),
        "cdn": lambda: cdn_lookup(domain, context=context),
        "email_security": lambda: email_security_lookup(domain),
        "subdomains": lambda: subdomain_lookup(domain),
    }

    def timed(collect):
        started = time.monotonic()
        result = collect()
        return result, round(time.monotonic() - started, 3)

    deadline = time.monotonic() + SCAN_DEADLINE_SECONDS
    futures = {key: COLLECTOR_POOL.submit(timed, collect) for key, collect in collectors.items()}

    results = {}
    module_meta = {}

    for key, future in futures.items():
        try:
            result, duration = future.result(timeout=max(0, deadline - time.monotonic()))
            meta = {"status": _module_status(result), "duration_seconds": duration}
        except FutureTimeout:
            result = dict(TIMED_OUT_RESULTS.get(key, {}), error="Collector did not finish before the scan deadline")
            meta = {"status": "timeout", "duration_seconds": SCAN_DEADLINE_SECONDS}
        except Exception:
            result = {"error": "Collector failed unexpectedly"}
            meta = {"status": "error"}

        if key == "dns" and result.get("unresolved_record_types"):
            meta["unresolved_record_types"] = result["unresolved_record_types"]

        results[key] = result
        module_meta[key] = meta

    return results, module_meta


def _module_status(result):
    if result.get("status") in ("complete", "partial", "unavailable"):
        return result["status"]
    if result.get("error"):
        return "unavailable"
    if any(ip.get("enrichment_error") for ip in result.get("ips") or []):
        return "partial"
    return "complete"


@app.post("/scan")
def scan(request : ScanRequest):

    domain = request.domain

    if not SCAN_SLOTS.acquire(timeout=SCAN_QUEUE_SECONDS):
        raise HTTPException(status_code=503, detail="Scanner is busy. Please try again shortly.")

    try:
        started_at = datetime.now(timezone.utc)
        results, module_meta = _run_collectors(domain)
    finally:
        SCAN_SLOTS.release()

    dns_result = results["dns"]
    whois_result = results["whois"]
    ssl_result = results["ssl"]
    ip_result = results["ip"]
    website_result = results["website"]

    technology_result = results["technology"]
    cdn_result = results["cdn"]
    email_security_result = results["email_security"]
    subdomains_result = results["subdomains"]

    errors = {
        # usin get coz we get only if error exists
        "dns": dns_result.get("error"),
        "whois": whois_result.get("error"),
        "ssl": ssl_result.get("error"),
        "ip": ip_result.get("error"),
        "website" : website_result.get("error"),

        "technology": technology_result.get("error"),
        "cdn": cdn_result.get("error"),
        "email_security": email_security_result.get("error"),
        "subdomains": subdomains_result.get("error"),

    }

    clean_errors = {}

    for key, value in errors.items():
        if value is not None:
            clean_errors[key] = value
    errors = clean_errors

    result = {
        "domain" : domain,
        "domainexists" : dns_result.get("domainexists"),
        "dns" : dns_result.get("dns"),
        "whois" : whois_result,
        "ssl" : ssl_result,
        "ip" : ip_result,
        "website" : website_result,

        "technology": technology_result,
        "cdn": cdn_result,
        "email_security": email_security_result,
        "subdomains": subdomains_result,
        "scan_meta": {
            "schema_version": SCHEMA_VERSION,
            "started_at": started_at.isoformat().replace("+00:00", "Z"),
            "duration_seconds": round((datetime.now(timezone.utc) - started_at).total_seconds(), 3),
            "deadline_seconds": SCAN_DEADLINE_SECONDS,
        },
        "module_meta": module_meta,
    }

    # if theres smth in errors show em
    if errors:
        result["errors"] = errors

    try:
        result["analysis"] = build_analysis(result)
    except Exception:
        result["analysis"] = {
            "version": "1",
            "observations": [],
            "unavailable": [],
        }
        result.setdefault("errors", {})["analysis"] = "Analysis layer unavailable"

    # Normalized evidence is additive; the raw module payloads above stay as-is.
    try:
        result["infrastructure"] = normalize(result)
    except Exception:
        result.setdefault("errors", {})["infrastructure"] = "Normalization unavailable"

    return result


@app.post("/snapshot")
def snapshot(request: SnapshotRequest):
    return make_snapshot(request.scan, captured_at=request.captured_at)


@app.post("/compare")
def compare_snapshots(request: CompareRequest):
    return compare(request.first, request.second)


@app.get("/monitors")
def list_monitors():
    return MONITOR_STORE.list_state()


@app.post("/monitors")
def create_monitor(request: MonitorCreateRequest):
    return MONITOR_STORE.add_monitor(request.domain, interval_minutes=request.interval_minutes)


@app.delete("/monitors/{monitor_id}")
def remove_monitor(monitor_id: str):
    if not MONITOR_STORE.delete_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="Monitor not found.")
    return {"deleted": True, "id": monitor_id}


@app.post("/monitors/{monitor_id}/run")
def run_monitor_now(monitor_id: str):
    outcome = MONITOR_STORE.run_monitor_check(
        monitor_id,
        lambda target_domain: scan(ScanRequest(domain=target_domain)),
    )
    if outcome is None:
        raise HTTPException(status_code=404, detail="Monitor not found.")
    return outcome


@app.post("/monitors/alerts/{alert_id}/ack")
def acknowledge_monitor_alert(alert_id: str):
    updated = MONITOR_STORE.acknowledge_alert(alert_id)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return updated


@app.post("/ai/summarize")
def ai_summarize(
    request: AiSummarizeRequest,
    x_gemini_api_key: str | None = Header(default=None),
):
    try:
        return summarize_evidence(
            request.scan,
            comparison=request.comparison,
            alerts=request.alerts,
            api_key=x_gemini_api_key,
        )
    except AiAssistantError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/ai/chat")
def ai_chat(
    request: AiChatRequest,
    x_gemini_api_key: str | None = Header(default=None),
):
    try:
        return chat_evidence(
            request.scan,
            messages=request.messages,
            comparison=request.comparison,
            alerts=request.alerts,
            api_key=x_gemini_api_key,
        )
    except AiAssistantError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


RESERVED_FRONTEND_PREFIXES = {"scan", "snapshot", "compare", "monitors", "ai", "health"}


def register_frontend_routes(target_app: FastAPI, dist_dir: Path | None = None):
    if dist_dir is None:
        configured = os.getenv("HOSTHUNTER_STATIC_DIR", "").strip()
        dist_dir = Path(configured) if configured else Path(__file__).resolve().parents[1] / "frontend" / "dist"

    index_html = dist_dir / "index.html"
    if not dist_dir.is_dir() or not index_html.is_file():
        return

    existing_paths = {getattr(route, "path", None) for route in target_app.routes}
    assets_dir = dist_dir / "assets"
    if "/assets" not in existing_paths and assets_dir.is_dir():
        target_app.mount("/assets", StaticFiles(directory=assets_dir), name="frontend-assets")
        existing_paths.add("/assets")

    if "/" not in existing_paths:
        @target_app.get("/", include_in_schema=False)
        def serve_index():
            return FileResponse(index_html)
        existing_paths.add("/")

    for path in sorted(dist_dir.iterdir()):
        if not path.is_file() or path.name == "index.html":
            continue
        route_path = f"/{path.name}"
        if path.name in RESERVED_FRONTEND_PREFIXES or route_path in existing_paths:
            continue

        @target_app.get(route_path, include_in_schema=False)
        def serve_dist_file(file_path: Path = path):
            return FileResponse(file_path)
        existing_paths.add(route_path)


_configured_static_dir = os.getenv("HOSTHUNTER_STATIC_DIR", "").strip()
_default_dist_dir = (
    Path(_configured_static_dir)
    if _configured_static_dir
    else Path(__file__).resolve().parents[1] / "frontend" / "dist"
)
register_frontend_routes(app, _default_dist_dir)

# Preserve the JSON root greeting when no built frontend bundle is present.
if "/" not in {getattr(route, "path", None) for route in app.routes}:
    @app.get("/")
    def home():
        return {"message": "Welcome to hosthunter API"}
