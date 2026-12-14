"""Evaluate dual-provider Certificate Transparency coverage and disagreement across domains.

Runs modules.subdomain_module.subdomain_lookup on the 200-domain Tranco list
(eval/domains.csv), caches sanitized per-domain metrics in eval/results/ct_eval.jsonl,
and writes an aggregate counts-only summary to eval/data/ct_eval_summary.json.
"""
import argparse
import csv
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EVAL_DIR.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from modules.subdomain_module import subdomain_lookup  # noqa: E402


def load_domains(path, limit=None):
    rows = []
    with open(path, encoding="utf-8") as handle:
        lines = (line for line in handle if not line.startswith("#") and line.strip())
        for row in csv.DictReader(lines):
            rows.append({
                "domain": row["domain"].strip(),
                "category": row["category"].strip(),
                "tranco_rank": int(row["tranco_rank"]) if row.get("tranco_rank") else None,
            })
            if limit is not None and len(rows) >= limit:
                break
    return rows


def summarize_result(row, result, duration_seconds):
    providers = result.get("providers") or {}
    source_summary = result.get("source_summary") or {}
    return {
        "domain": row["domain"],
        "category": row["category"],
        "status": result.get("status"),
        "duration_seconds": round(duration_seconds, 3),
        "returned_count": result.get("returned_count", 0),
        "wildcard_count": result.get("wildcard_count", 0),
        "truncated": bool(result.get("truncated")),
        "agreed_count": source_summary.get("agreed_count", 0),
        "only_by_provider": source_summary.get("only_by_provider") or {},
        "providers": {
            key: {
                "status": info.get("status"),
                "returned_count": info.get("returned_count", 0),
                "wildcard_count": info.get("wildcard_count", 0),
                "truncated": bool(info.get("truncated")),
                "error": info.get("error"),
            }
            for key, info in providers.items()
        },
    }


def build_aggregate(rows, cache_by_domain):
    overall_status = Counter()
    provider_status = defaultdict(Counter)
    provider_errors = defaultdict(Counter)
    by_category = defaultdict(Counter)
    agreement = Counter()
    durations = []

    for row in rows:
        entry = cache_by_domain.get(row["domain"])
        if not entry:
            continue

        durations.append(entry["duration_seconds"])
        overall_status[entry["status"]] += 1
        by_category[row["category"]][entry["status"]] += 1

        if entry["returned_count"] > 0:
            agreement["domains_with_any_name"] += 1
        agreement["total_returned_names"] += entry["returned_count"]
        agreement["total_agreed_names"] += entry["agreed_count"]
        for key, count in (entry.get("only_by_provider") or {}).items():
            agreement[f"unique_{key}"] += count

        cs_status = (entry["providers"].get("certspotter") or {}).get("status")
        crt_status = (entry["providers"].get("crtsh") or {}).get("status")
        if cs_status and crt_status:
            agreement[f"pair::{cs_status}::{crt_status}"] += 1

        for key, info in (entry.get("providers") or {}).items():
            provider_status[key][info.get("status")] += 1
            if info.get("returned_count", 0) > 0:
                provider_status[key]["with_names"] += 1
            if info.get("error"):
                provider_errors[key][info["error"]] += 1

    durations.sort()
    n = len(durations)
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domains": n,
        "overall_status": dict(overall_status),
        "by_category": {cat: dict(counts) for cat, counts in sorted(by_category.items())},
        "providers": {
            key: {
                "statuses": dict(counts),
                "errors": dict(provider_errors[key]),
            }
            for key, counts in sorted(provider_status.items())
        },
        "coverage_and_disagreement": dict(agreement),
        "latency_seconds": {
            "p50": durations[n // 2] if n else None,
            "max": durations[-1] if n else None,
            "mean": round(sum(durations) / n, 3) if n else None,
        },
    }


def _load_cache(cache_path):
    cache = {}
    if not cache_path.exists():
        return cache
    with open(cache_path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            item = json.loads(line)
            cache[item["domain"]] = item
    return cache


def run_eval(domains_path, delay, limit, cache_path, out_path):
    rows = load_domains(domains_path, limit=limit)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache = _load_cache(cache_path)

    with open(cache_path, "a", encoding="utf-8") as handle:
        for idx, row in enumerate(rows, start=1):
            domain = row["domain"]
            if domain not in cache:
                started = time.monotonic()
                res = subdomain_lookup(domain)
                duration = time.monotonic() - started
                entry = summarize_result(row, res, duration)
                cache[domain] = entry
                handle.write(json.dumps(entry) + "\n")
                handle.flush()
                if delay > 0 and idx < len(rows):
                    time.sleep(delay)

            if idx % 25 == 0 or idx == len(rows):
                print(f"Evaluated {idx}/{len(rows)} domains", flush=True)

    summary = build_aggregate(rows, cache)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(f"Wrote CT summary to {out_path}")
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domains", default=str(EVAL_DIR / "domains.csv"))
    parser.add_argument("--delay", type=float, default=1.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--cache", default=str(EVAL_DIR / "results" / "ct_eval.jsonl"))
    parser.add_argument("--out", default=str(EVAL_DIR / "data" / "ct_eval_summary.json"))
    args = parser.parse_args()

    run_eval(
        domains_path=Path(args.domains),
        delay=args.delay,
        limit=args.limit,
        cache_path=Path(args.cache),
        out_path=Path(args.out),
    )


if __name__ == "__main__":
    main()
