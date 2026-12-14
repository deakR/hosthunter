# HostHunter engineering decisions

## 1. Modular reconnaissance architecture

**Decision.** HostHunter separates reconnaissance into nine independent modules for DNS, WHOIS, SSL/TLS, IP intelligence, website analysis, technology detection, CDN detection, email security, and certificate-transparency subdomains.

**Why.** Each module owns a focused responsibility, making the system easier to extend, test, and maintain as capabilities are added.

## 2. Partial failure handling

**Decision.** A failure or timeout in one reconnaissance module does not terminate the scan.

**Why.** External DNS, WHOIS, HTTP, IP intelligence, and certificate-transparency lookups fail independently. Returning successful results alongside module-specific errors and partial statuses keeps the API resilient and truthful.

## 3. Public-destination validation across redirects and TLS

**Decision.** HTTP requests in `backend/utils/http_client.py` validate every redirect hop with `ensure_public_destination` before connecting, and `backend/modules/ssl_module.py` pins its TLS socket connection to a validated public IP from `ScanContext.public_addresses()` while passing the original domain as `server_hostname` for SNI and certificate verification.

**Why.** The scan endpoint accepts user-supplied domains. Checking only the initial hostname would let a public site redirect to or rebind toward private, loopback, link-local, or cloud-metadata addresses.

## 4. DKIM detection

**Decision.** DKIM detection checks a defined set of common selectors and reports `Unknown` when no usable record is found.

**Why.** A missing result does not prove DKIM is disabled. A domain may use a custom selector outside the set HostHunter checks.

## 5. Backend as the source of truth

**Decision.** The frontend renders reconnaissance results, statuses, and observations returned by the backend rather than duplicating collection or correlation logic.

**Why.** Centralizing collection and interpretation ensures the UI reflects the actual API contract.

## 6. Explicit uncertainty

**Decision.** HostHunter distinguishes states such as detected, missing, invalid, partial, unavailable, and unknown instead of collapsing unsuccessful or incomplete lookups into negative results.

**Why.** Reconnaissance data is frequently incomplete. Representing uncertainty explicitly avoids claiming absence when a lookup did not complete.

## 7. No synthesized verdict or security score

**Decision.** The API and UI do not issue a synthesized security verdict or numerical score.

**Why.** Passive reconnaissance observations describe observable configuration and infrastructure, which do not justify a composite security grade. The overview orients the user to returned evidence and limitations without replacing expert judgment.

## 8. Passive certificate-transparency subdomain discovery

**Decision.** Collect subdomain evidence concurrently from Cert Spotter (`certspotter`) and crt.sh (`crtsh`) as additive `/scan` captures returning per-provider status (`providers`), source agreement (`source_summary`), source-tagged hostnames (`sources`), wildcard state, issuance counts, validity timestamps, and collection limitations.

**Why.** Certificate-transparency records add passive hostname evidence without DNS brute forcing or active probing, and tracking each source independently preserves provenance and partial-failure semantics when either provider rate-limits or times out.

**Rejected.** Treating certificate names as live assets, resolving every returned name during the scan, or silently merging names without source attribution.

## 9. Backend-owned correlation rules

**Decision.** Generate deterministic, evidence-referenced analysis in `backend/analysis/engine.py` after collection. Each rule emits either an observation with cited fields and limitations or an unavailable entry.

**Why.** Keeping correlation rules on the backend preserves a single source of truth while preventing unsupported scores, severity labels, confidence ratings, or verdicts.

**Rejected.** Duplicating correlation logic in React or inferring reachability, origin exposure, or insecurity from missing signals.

## 10. Parallel collection under a scan deadline and module metadata

**Decision.** `backend/main.py` executes all nine collectors in parallel on `COLLECTOR_POOL` under a shared 20-second deadline (`SCAN_DEADLINE_SECONDS`), deduplicates per-scan DNS resolution and website HTTP fetches via `ScanContext`, and emits `scan_meta` and per-module `module_meta` recording `status`, `duration_seconds`, and `unresolved_record_types` for partial DNS lookups.

**Why.** Sequential collection caused slow modules to push the total scan past the client timeout and hid whether a missing value came from a timeout, a crash, or genuine absence.

**Rejected.** Running collectors sequentially or returning empty lists for timed-out DNS record types without marking them unresolved.

## 11. Additive evidence normalization and conservative snapshot comparison

**Decision.** `backend/analysis/normalize.py` maps raw scan payloads into canonical, status-tagged fields under `infrastructure`, and `backend/analysis/compare.py` creates versioned snapshots and conservative same-domain diffs locally without network I/O.

**Why.** Comparing raw module dictionaries directly confuses reordered arrays, capture timestamps, and incomplete lookups with real infrastructure changes. Tagging every normalized field with `complete`, `partial`, or `unavailable` lets `compare` refuse unsupported removal or addition claims when either capture was incomplete.

**Rejected.** Diffing raw JSON directly or treating fields missing from a timed-out collector as removed infrastructure.
