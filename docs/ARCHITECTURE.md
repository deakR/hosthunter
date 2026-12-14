# HostHunter architecture

## System boundary

HostHunter has a React frontend in `frontend/` and a FastAPI backend in `backend/`. The frontend presents returned evidence. The backend owns domain validation, public-data collection, deterministic analysis, and the `/scan` response contract.

## Scan flow

1. A user submits a domain through the landing page.
2. The frontend validates the input and sends `POST /scan` with `{ "domain": "example.com" }`.
3. The backend normalizes and validates the domain, rejecting malformed input, credentials, IP literals, and invalid labels.
4. `backend/main.py` acquires a concurrency slot from `SCAN_SLOTS` and runs all nine collectors in parallel on `COLLECTOR_POOL`, a `ThreadPoolExecutor`, under `SCAN_DEADLINE_SECONDS` set to 20 seconds by default.
5. Collectors share a per-scan `ScanContext` in `backend/utils/scan_context.py`, so domain DNS resolution and the website HTTP fetch happen once per scan rather than once per collector.
6. The backend assembles one response containing the raw module payloads, `scan_meta`, `module_meta`, and an optional `errors` map for failed or timed-out modules. Successful module data remains present when another module fails or misses the scan deadline.
7. `backend/analysis/engine.py` derives deterministic, evidence-referenced observations and unavailable entries in `analysis` without making network calls.
8. `backend/analysis/normalize.py` builds the additive `infrastructure` payload, mapping raw fields to canonical values with per-field availability statuses.
9. The frontend commits the response and renders the results workspace without waiting for decorative animation.

## Ownership and invariants

- `backend/main.py` owns the `/scan`, `/snapshot`, and `/compare` schemas, concurrency limits, the 20-second scan deadline, `scan_meta`, and `module_meta`.
- `backend/utils/scan_context.py` deduplicates domain resolution and website HTTP fetches across parallel collectors in a single scan.
- `backend/utils/http_client.py` follows HTTP redirects manually, validates each hop against public IP rules, pins the validated IP on the outbound socket, and caps response bodies at `MAX_RESPONSE_BYTES` (2 MiB by default).
- `backend/modules/` contains the nine independent evidence collectors for DNS, WHOIS, SSL/TLS, IP, Website, Technology, CDN, Email Security, and Subdomains.
- `backend/analysis/engine.py` owns the deterministic cross-module analysis rules and must not perform network I/O.
- `backend/analysis/normalize.py` maps raw scan payloads into canonical, status-tagged fields under `infrastructure`.
- `backend/analysis/compare.py` creates versioned snapshots with `make_snapshot` and runs local, network-free same-domain diffs with `compare`.
- `eval/` holds repeatable domain lists, scan runners, and comparison scripts used to measure latency, partial-failure behavior, and collector output.
- `frontend/src/lib/api.js` owns request transport and the 35-second client timeout.
- `frontend/src/App.jsx` owns landing, scanning, and results phase transitions.
- `frontend/src/components/results/` renders returned orientation, module evidence, and raw-response disclosure without inventing backend fields or conclusions.
- `frontend/src/lib/snapshotStore.js` and `frontend/src/components/results/SnapshotPanel.jsx` persist snapshots locally in browser `IndexedDB` and render `/compare` diffs without server-side history storage.

## Evidence semantics

An unavailable lookup, missing field, unsupported detector, and unknown value are different states. `module_meta` records per-module status as `complete`, `partial`, `unavailable`, `timeout`, or `error`, along with `duration_seconds` and `unresolved_record_types` when DNS fails mid-lookup. Unknown does not mean insecure, and a result record does not support a synthesized security score or verdict.

Certificate-transparency subdomain results describe names present in the provider's certificate index. They do not establish current resolution, reachability, or ownership. Analysis observations cite returned fields and state their limitations.

## Related documents

- `PRODUCT.md` defines product intent and non-goals.
- `DESIGN_SYSTEM.md` defines implemented visual and interaction guidance.
- `DECISIONS.md` records durable choices and their rationale.
- `AGENTS.md` gives coding agents the operating map for safe changes.
