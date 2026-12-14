"""Evidence-gated Gemini AI summary and Q&A helper tuned for the free tier."""
import json
import os
import requests

MODEL_ID = "gemini-3.5-flash-lite"
API_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL_ID}:generateContent"
REQUEST_TIMEOUT_SECONDS = 30
MAX_SUBDOMAIN_SAMPLE = 15
MAX_CHAT_MESSAGES = 6

SUMMARY_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "headline": {"type": "STRING"},
        "key_findings": {"type": "ARRAY", "items": {"type": "STRING"}},
        "uncertainty_notes": {"type": "ARRAY", "items": {"type": "STRING"}},
        "recommended_checks": {"type": "ARRAY", "items": {"type": "STRING"}},
    },
    "required": ["headline", "key_findings", "uncertainty_notes", "recommended_checks"],
}

SUMMARY_SYSTEM_PROMPT = (
    "You summarize passive domain reconnaissance for HostHunter using ONLY the JSON evidence provided.\n"
    "Rules:\n"
    "- Never invent risk scores or call a site Safe or Insecure overall.\n"
    "- Whenever a module or field status is unavailable, timeout, error, partial, or Unknown, state that explicitly and never claim the underlying record was removed or disabled.\n"
    "- Cite exact field or module keys in parentheses (e.g. email_security.dmarc.policy, module_meta.subdomains.status, web_delivery.ipv4_addresses).\n"
    "- Keep bullets concise and clear for domain owners and engineers."
)

CHAT_SYSTEM_PROMPT = (
    "You answer follow-up questions about a HostHunter reconnaissance scan, comparison diff, and monitor alerts using ONLY the supplied evidence JSON.\n"
    "Rules:\n"
    "- Never invent facts outside the provided evidence.\n"
    "- Never turn unavailable, timeout, error, or Unknown lookups into absences or removals; say the data is unavailable or not comparable.\n"
    "- Cite the relevant module or field path concisely in parentheses when answering."
)


class AiAssistantError(Exception):
    status_code = 500


class AiConfigError(AiAssistantError):
    status_code = 400


class AiRateLimitError(AiAssistantError):
    status_code = 429


def _resolve_api_key(api_key=None):
    key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
    if not key:
        key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key:
        raise AiConfigError(
            "Gemini API key is not configured. Set GEMINI_API_KEY on the backend or enter a free-tier Gemini key."
        )
    return key


def _compact_comparison(comparison):
    if not isinstance(comparison, dict):
        return None
    if not comparison.get("comparable"):
        return {"comparable": False, "reason": comparison.get("reason")}
    categories = {}
    for cat, details in (comparison.get("categories") or {}).items():
        if cat == "domain_control":
            fields = {
                name: {"state": info.get("state"), "old": info.get("old"), "new": info.get("new")}
                for name, info in (details.get("fields") or {}).items()
                if name == "nameservers"
            }
        else:
            fields = {
                name: {
                    "state": info.get("state"),
                    "old": info.get("old"),
                    "new": info.get("new"),
                    "added": info.get("added"),
                    "removed": info.get("removed"),
                    "inconclusive": info.get("inconclusive"),
                }
                for name, info in (details.get("fields") or {}).items()
                if info.get("state") != "unchanged"
            }
        categories[cat] = {"state": details.get("state"), "fields": fields}
    return {
        "comparable": True,
        "identical_evidence": comparison.get("identical_evidence"),
        "categories": categories,
    }


def build_evidence_context(scan, comparison=None, alerts=None):
    """Build a compact token-bounded evidence packet omitting raw WHOIS PII."""
    website = scan.get("website") or {}
    sec_headers = website.get("security_headers") or {}
    enabled_headers = [
        name for name, val in sec_headers.items()
        if (isinstance(val, dict) and val.get("enabled") is True) or (not isinstance(val, dict) and val)
    ]
    subdomains = scan.get("subdomains") or {}
    sub_names = [
        {"hostname": item.get("hostname"), "sources": item.get("sources")}
        for item in (subdomains.get("names") or [])[:MAX_SUBDOMAIN_SAMPLE]
        if item.get("hostname")
    ]
    ssl = scan.get("ssl") or {}
    tech = scan.get("technology") or {}

    context = {
        "domain": scan.get("domain"),
        "domainexists": scan.get("domainexists"),
        "module_meta": scan.get("module_meta") or {},
        "errors": scan.get("errors") or {},
        "dns": scan.get("dns") or {},
        "ssl": {
            "days_until_expiry": ssl.get("days_until_expiry"),
            "is_expired": ssl.get("is_expired"),
            "valid_until": ssl.get("valid_until"),
            "issuer": (ssl.get("issuer") or {}).get("organization_name"),
            "error": ssl.get("error"),
        },
        "ip": {
            "ips": [
                {
                    "address": entry.get("address"),
                    "asn": entry.get("asn"),
                    "organization": entry.get("organization"),
                    "enrichment_error": entry.get("enrichment_error"),
                }
                for entry in (scan.get("ip") or {}).get("ips") or []
            ],
            "error": (scan.get("ip") or {}).get("error"),
        },
        "website": {
            "scheme": website.get("scheme"),
            "final_url": website.get("final_url"),
            "status_code": website.get("status_code"),
            "enabled_security_headers": enabled_headers,
            "error": website.get("error"),
        },
        "technology": {
            "web_server": (tech.get("web_server") or {}).get("name"),
            "cms": (tech.get("cms") or {}).get("name"),
            "frameworks": (tech.get("frontend") or {}).get("frameworks") or [],
            "error": tech.get("error"),
        },
        "cdn": scan.get("cdn") or {},
        "email_security": scan.get("email_security") or {},
        "subdomains": {
            "status": subdomains.get("status"),
            "returned_count": subdomains.get("returned_count", 0),
            "truncated": subdomains.get("truncated", False),
            "providers": subdomains.get("providers"),
            "source_summary": subdomains.get("source_summary"),
            "sample_hostnames": sub_names,
            "error": subdomains.get("error"),
        },
        "analysis": scan.get("analysis") or {},
    }
    comp = _compact_comparison(comparison)
    if comp is not None:
        context["comparison"] = comp
    if alerts:
        context["alerts"] = [
            {"severity": a.get("severity"), "rule": a.get("rule"), "title": a.get("title"), "detail": a.get("detail")}
            for a in alerts[:10]
        ]
    return context


def _post_gemini(body, key):
    try:
        resp = requests.post(
            API_URL,
            headers={"x-goog-api-key": key, "Content-Type": "application/json"},
            json=body,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        raise AiAssistantError(f"Unable to reach Gemini API: {exc}") from exc

    if resp.status_code == 200:
        data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]
    if resp.status_code == 429:
        raise AiRateLimitError("Gemini free-tier rate limit reached. Wait a moment before retrying.")
    if resp.status_code in (400, 401, 403):
        raise AiConfigError("Gemini API key was rejected or the request is invalid.")
    raise AiAssistantError(f"Gemini API failed with HTTP {resp.status_code}.")


def summarize_evidence(scan, comparison=None, alerts=None, api_key=None):
    """Generate a concise evidence-grounded structured summary using Gemini free tier."""
    key = _resolve_api_key(api_key)
    context = build_evidence_context(scan, comparison=comparison, alerts=alerts)
    body = {
        "systemInstruction": {"parts": [{"text": SUMMARY_SYSTEM_PROMPT}]},
        "contents": [{
            "role": "user",
            "parts": [{"text": f"Evidence JSON:\n{json.dumps(context, separators=(',', ':'))}"}],
        }],
        "generationConfig": {
            "temperature": 0.0,
            "maxOutputTokens": 512,
            "responseMimeType": "application/json",
            "responseSchema": SUMMARY_SCHEMA,
        },
    }
    raw_text = _post_gemini(body, key)
    parsed = json.loads(raw_text)
    return {
        "model": MODEL_ID,
        "headline": parsed.get("headline", ""),
        "key_findings": parsed.get("key_findings") or [],
        "uncertainty_notes": parsed.get("uncertainty_notes") or [],
        "recommended_checks": parsed.get("recommended_checks") or [],
    }


def chat_evidence(scan, messages, comparison=None, alerts=None, api_key=None):
    """Answer follow-up questions strictly grounded in the current HostHunter evidence."""
    key = _resolve_api_key(api_key)
    context = build_evidence_context(scan, comparison=comparison, alerts=alerts)
    trimmed = [
        {
            "role": "model" if msg.get("role") in ("assistant", "model") else "user",
            "parts": [{"text": str(msg.get("content") or "")[:1500]}],
        }
        for msg in (messages or [])[-MAX_CHAT_MESSAGES:]
        if str(msg.get("content") or "").strip()
    ]
    if not trimmed:
        raise AiConfigError("Provide at least one non-empty message.")

    body = {
        "systemInstruction": {
            "parts": [
                {"text": CHAT_SYSTEM_PROMPT},
                {"text": f"Current HostHunter evidence JSON:\n{json.dumps(context, separators=(',', ':'))}"},
            ]
        },
        "contents": trimmed,
        "generationConfig": {
            "temperature": 0.0,
            "maxOutputTokens": 512,
        },
    }
    reply = _post_gemini(body, key)
    return {"model": MODEL_ID, "reply": reply.strip()}
