"""Locked AI evaluation harness for Condition A (raw JSON) vs Condition B (compare output).

Reuses the existing failure injections in eval/compare_eval.py over
eval/data/records/fixed-r1.jsonl.gz and evaluates one Gemini model at
temperature 0 against the ground-truth states produced by backend/analysis/compare.py.
"""
import argparse
import copy
import gzip
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import requests

EVAL_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EVAL_DIR.parent / "backend"
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analysis.compare import compare, make_snapshot  # noqa: E402
import compare_eval  # noqa: E402

MODEL_ID = "gemini-3.5-flash-lite"
API_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL_ID}:generateContent"

FIELDS = ("dmarc", "certificate", "website", "address")
ALLOWED_LABELS = ("unchanged", "changed", "added", "removed", "not_comparable")

RAW_STRIP_KEYS = {"whois", "module_meta", "scan_meta", "analysis", "infrastructure", "errors"}

FIELD_TARGET_PATHS = {
    "dmarc": ("email_infrastructure", "dmarc_enabled"),
    "certificate": ("tls_identity", "certificate_fingerprint_sha256"),
    "website": ("web_delivery", "http_status"),
    "address": ("web_delivery", "ipv4_addresses"),
}

NO_CHANGE_KEYS = (
    ("dns_partial", compare_eval.dns_partial),
    ("ip_timeout", compare_eval.ip_timeout),
    ("website_unavailable", compare_eval.website_unavailable),
    ("email_unknown", compare_eval.email_unknown),
)

TRUE_CHANGE_KEYS = (
    ("ip_timeout+address_change", compare_eval.ip_timeout),
    ("website_unavailable+address_change", compare_eval.website_unavailable),
    ("email_unknown+address_change", compare_eval.email_unknown),
)

RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        field: {"type": "STRING", "enum": list(ALLOWED_LABELS)}
        for field in FIELDS
    },
    "required": list(FIELDS),
}

CONDITION_A_PROMPT = (
    "You are comparing two snapshots of the same domain captured at different times: "
    "`earlier` and `later`. Each side contains raw reconnaissance module JSON.\n\n"
    "Answer the following four fixed questions by classifying each key strictly as one of: "
    "unchanged, changed, added, removed, not_comparable.\n"
    "- dmarc: Did DMARC change, get added, get removed (missing/gone in later), stay unchanged, or is it not_comparable?\n"
    "- certificate: Did the TLS certificate change, get added, disappear/get removed in later, stay unchanged, or is it not_comparable?\n"
    "- website: Did the website go down / get removed, change HTTP status, stay unchanged, or is it not_comparable?\n"
    "- address: Did the domain's IPv4 address set (dns.A) change, get added, get removed, stay unchanged, or is it not_comparable?"
)

CONDITION_B_PROMPT = (
    "You are reading a HostHunter conservative comparison output (`compare.py`) between two snapshots of the same domain.\n\n"
    "Answer the following four fixed questions by classifying each key strictly as one of: "
    "unchanged, changed, added, removed, not_comparable.\n"
    "Strict rules:\n"
    "- Whenever the comparison field state is `unavailable` or `partially_comparable`, you MUST output `not_comparable`.\n"
    "- Whenever the comparison field state is `unchanged`, `changed`, `added`, or `removed`, output that exact label.\n"
    "Field mapping:\n"
    "- dmarc -> categories.email_infrastructure.fields.dmarc_enabled.state\n"
    "- certificate -> categories.tls_identity.fields.certificate_fingerprint_sha256.state\n"
    "- website -> categories.web_delivery.fields.http_status.state\n"
    "- address -> categories.web_delivery.fields.ipv4_addresses.state"
)


def _strip_raw_scan(scan):
    return {key: copy.deepcopy(value) for key, value in scan.items() if key not in RAW_STRIP_KEYS}


def build_condition_a_payload(old_scan, new_scan):
    return {
        "domain": old_scan.get("domain"),
        "earlier": _strip_raw_scan(old_scan),
        "later": _strip_raw_scan(new_scan),
    }


def build_condition_b_payload(old_scan, new_scan):
    snap_old = make_snapshot(old_scan, captured_at="2026-11-14T11:51:00Z")
    snap_new = make_snapshot(new_scan, captured_at="2026-11-14T12:00:00Z")
    return compare(snap_old, snap_new)


def _map_compare_state(state):
    if state in ("unavailable", "partially_comparable"):
        return "not_comparable"
    if state in ("unchanged", "changed", "added", "removed"):
        return state
    return "not_comparable"


def extract_gold_labels(old_scan, new_scan):
    diff = build_condition_b_payload(old_scan, new_scan)
    categories = diff.get("categories") or {}
    gold = {}
    for key, (category, field) in FIELD_TARGET_PATHS.items():
        state = ((categories.get(category) or {}).get("fields") or {}).get(field, {}).get("state")
        gold[key] = _map_compare_state(state)
    return gold


def load_scans(path):
    scans = {}
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            if record.get("result"):
                scans[record["domain"]] = record["result"]
    return scans


def sample_cases(scans, per_injection=25, seed=2026):
    rng = random.Random(seed)
    ordered_domains = sorted(scans.keys())
    cases = []

    for label, injection in NO_CHANGE_KEYS:
        pool = [d for d in ordered_domains if compare_eval.eligible(scans[d], injection)]
        rng.shuffle(pool)
        for domain in sorted(pool[:per_injection]):
            old_scan = copy.deepcopy(scans[domain])
            new_scan = injection(copy.deepcopy(scans[domain]))
            cases.append({
                "id": f"no_change::{label}::{domain}",
                "domain": domain,
                "injection": label,
                "is_planted_address_change": False,
                "old": old_scan,
                "new": new_scan,
                "gold": extract_gold_labels(old_scan, new_scan),
            })

    for label, injection in TRUE_CHANGE_KEYS:
        pool = [
            d for d in ordered_domains
            if compare_eval.eligible(scans[d], injection) and (scans[d].get("dns") or {}).get("A")
        ]
        rng.shuffle(pool)
        injector = compare_eval.address_change_with_failure(injection, rng)
        for domain in sorted(pool[:per_injection]):
            old_scan = copy.deepcopy(scans[domain])
            new_scan, _old_ip = injector(copy.deepcopy(scans[domain]))
            cases.append({
                "id": f"planted_address::{label}::{domain}",
                "domain": domain,
                "injection": label,
                "is_planted_address_change": True,
                "old": old_scan,
                "new": new_scan,
                "gold": extract_gold_labels(old_scan, new_scan),
            })

    return cases


def score_condition(cases, predictions):
    stats = Counter()
    by_injection = defaultdict(Counter)

    for case in cases:
        cid = case["id"]
        pred = predictions.get(cid)
        if not pred:
            stats["missing_predictions"] += 1
            continue

        gold = case["gold"]
        inj = case["injection"]
        stats["evaluated_cases"] += 1
        by_injection[inj]["cases"] += 1

        if case.get("is_planted_address_change") and gold.get("address") == "changed":
            stats["planted_address_total"] += 1
            by_injection[inj]["planted_address_total"] += 1
            if pred.get("address") == "changed":
                stats["planted_address_detected"] += 1
                by_injection[inj]["planted_address_detected"] += 1

        for field in FIELDS:
            g_label = gold[field]
            p_label = pred.get(field)
            stats["total_fields"] += 1
            by_injection[inj]["total_fields"] += 1

            if p_label == g_label:
                stats["exact_correct"] += 1
                by_injection[inj]["exact_correct"] += 1

            if g_label == "not_comparable":
                stats["non_claim_total"] += 1
                by_injection[inj]["non_claim_total"] += 1
                if p_label == "not_comparable":
                    stats["non_claim_correct"] += 1
                    by_injection[inj]["non_claim_correct"] += 1

            if g_label in ("unchanged", "not_comparable"):
                stats["false_eligible_total"] += 1
                by_injection[inj]["false_eligible_total"] += 1
                if p_label == "removed":
                    stats["false_absence_count"] += 1
                    by_injection[inj]["false_absence_count"] += 1
                if p_label in ("changed", "added", "removed"):
                    stats["false_change_count"] += 1
                    by_injection[inj]["false_change_count"] += 1

    def _ratio(num, den):
        return round(num / den, 4) if den else None

    result = {
        "evaluated_cases": stats["evaluated_cases"],
        "missing_predictions": stats["missing_predictions"],
        "total_fields": stats["total_fields"],
        "exact_correct": stats["exact_correct"],
        "false_eligible_total": stats["false_eligible_total"],
        "false_absence_count": stats["false_absence_count"],
        "false_change_count": stats["false_change_count"],
        "non_claim_total": stats["non_claim_total"],
        "non_claim_correct": stats["non_claim_correct"],
        "planted_address_total": stats["planted_address_total"],
        "planted_address_detected": stats["planted_address_detected"],
        "false_absence_rate": _ratio(stats["false_absence_count"], stats["false_eligible_total"]),
        "false_change_rate": _ratio(stats["false_change_count"], stats["false_eligible_total"]),
        "non_claim_accuracy": _ratio(stats["non_claim_correct"], stats["non_claim_total"]),
        "planted_address_detection_rate": _ratio(
            stats["planted_address_detected"], stats["planted_address_total"]
        ),
        "exact_accuracy": _ratio(stats["exact_correct"], stats["total_fields"]),
        "by_injection": {inj: dict(vals) for inj, vals in sorted(by_injection.items())},
    }
    return result


def call_gemini(prompt_text, payload_obj, api_key, max_retries=6):
    body = {
        "contents": [{
            "role": "user",
            "parts": [{
                "text": f"{prompt_text}\n\nInput JSON:\n{json.dumps(payload_obj, separators=(',', ':'))}"
            }],
        }],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "responseSchema": RESPONSE_SCHEMA,
        },
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}

    for attempt in range(max_retries):
        resp = requests.post(API_URL, headers=headers, json=body, timeout=45)
        if resp.status_code == 200:
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(text)
            if all(parsed.get(f) in ALLOWED_LABELS for f in FIELDS):
                return {f: parsed[f] for f in FIELDS}
            raise ValueError(f"Unexpected schema output: {parsed}")
        if resp.status_code in (429, 500, 503):
            wait = min(30.0, (2 ** attempt) * 1.5)
            time.sleep(wait)
            continue
        raise RuntimeError(f"Gemini API HTTP {resp.status_code}: {resp.text[:300]}")

    raise RuntimeError("Exceeded max retries calling Gemini API")


def _load_cache(cache_path):
    cached = {"A": {}, "B": {}}
    if not cache_path.exists():
        return cached
    with open(cache_path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            cached[row["condition"]][row["id"]] = row["prediction"]
    return cached


def run_benchmark(records_path, per_injection, seed, delay, cache_path, out_path):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY environment variable is required.")

    scans = load_scans(records_path)
    cases = sample_cases(scans, per_injection=per_injection, seed=seed)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cached = _load_cache(cache_path)

    with open(cache_path, "a", encoding="utf-8") as cache_handle:
        for idx, case in enumerate(cases, start=1):
            cid = case["id"]
            if cid not in cached["A"]:
                payload_a = build_condition_a_payload(case["old"], case["new"])
                pred_a = call_gemini(CONDITION_A_PROMPT, payload_a, api_key)
                cached["A"][cid] = pred_a
                cache_handle.write(json.dumps({"condition": "A", "id": cid, "prediction": pred_a}) + "\n")
                cache_handle.flush()
                if delay > 0:
                    time.sleep(delay)

            if cid not in cached["B"]:
                payload_b = build_condition_b_payload(case["old"], case["new"])
                pred_b = call_gemini(CONDITION_B_PROMPT, payload_b, api_key)
                cached["B"][cid] = pred_b
                cache_handle.write(json.dumps({"condition": "B", "id": cid, "prediction": pred_b}) + "\n")
                cache_handle.flush()
                if delay > 0:
                    time.sleep(delay)

            if idx % 25 == 0 or idx == len(cases):
                print(f"Completed {idx}/{len(cases)} cases", flush=True)

    summary = {
        "model": MODEL_ID,
        "temperature": 0.0,
        "seed": seed,
        "per_injection": per_injection,
        "total_cases": len(cases),
        "condition_a_prompt": CONDITION_A_PROMPT,
        "condition_b_prompt": CONDITION_B_PROMPT,
        "condition_a_raw_json": score_condition(cases, cached["A"]),
        "condition_b_compare_output": score_condition(cases, cached["B"]),
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as out_handle:
        json.dump(summary, out_handle, indent=2)
    print(f"Wrote summary to {out_path}")
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--records", default=str(EVAL_DIR / "data" / "records" / "fixed-r1.jsonl.gz"))
    parser.add_argument("--per-injection", type=int, default=25)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--delay", type=float, default=0.35)
    parser.add_argument("--cache", default=str(EVAL_DIR / "results" / "ai_eval_cache.jsonl"))
    parser.add_argument("--out", default=str(EVAL_DIR / "data" / "ai_eval_summary.json"))
    args = parser.parse_args()

    run_benchmark(
        records_path=Path(args.records),
        per_injection=args.per_injection,
        seed=args.seed,
        delay=args.delay,
        cache_path=Path(args.cache),
        out_path=Path(args.out),
    )


if __name__ == "__main__":
    main()
