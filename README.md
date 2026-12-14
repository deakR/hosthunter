# HostHunter

HostHunter is an open-source passive reconnaissance tool that turns a domain's publicly observable footprint into one inspectable investigation. It gathers evidence across nine independent modules and keeps partial results and uncertainty explicit.

- Live application at https://hosthunter-recon.vercel.app
- Hosted API at https://hosthunter.onrender.com

## What HostHunter reads

Each investigation requests nine independent sources of public domain intelligence.

1. **DNS.** A, AAAA, MX, NS, and TXT records, delegation, and mail topology.
2. **WHOIS.** Registrar, lifecycle dates, nameservers, DNSSEC state, and available registration metadata.
3. **SSL / TLS.** Certificate identity, issuer, validity, public-key details, signatures, and fingerprints.
4. **IP intelligence.** Resolved addresses, ASN, organization, geolocation, IP version, and reverse DNS.
5. **Website.** HTTP status, redirects, metadata, final URL, and returned security headers.
6. **Technology.** Observable server, framework, CMS, frontend, and platform signals inferred from headers and markup.
7. **CDN.** Resolved-address and provider signals for known CDN infrastructure.
8. **Email security.** Published SPF and DMARC records, plus DKIM discovery through supported common selectors.
9. **Subdomains.** Hostnames observed across public certificate-transparency sources (`Cert Spotter` and `crt.sh`), with per-provider captures, source tags, wildcard state, and certificate-validity evidence.

HostHunter does not exploit, intrude on, or actively probe a target. A failed lookup does not erase successful module results. Unavailable, unknown, and not-detected states remain distinct from confirmed absence.

## How it works

1. Enter a domain in the landing-page investigation control.
2. The backend validates and normalizes the domain.
3. All nine modules run in parallel under a 20-second scan deadline while sharing a per-scan `ScanContext` for DNS resolution and HTTP fetches.
4. The backend adds `scan_meta`, `module_meta`, deterministic cross-module `analysis`, and normalized `infrastructure` evidence.
5. The frontend presents the overview, module details, provenance, and any module-level errors.

The frontend never changes the backend response schema to fit presentation examples. Technical values remain available alongside plain-language context.

## Repository layout

```text
HostHunter/
├── backend/
│   ├── main.py
│   ├── monitoring.py         # SQLite watchlist, scheduler, and deterministic drift rules
│   ├── requirements.txt
│   ├── .env.example          # Safe template for optional backend variables
│   ├── analysis/             # Cross-module rules, normalization, compare, and AI brief helper
│   ├── data/                 # CDN/IP range data and optional local monitoring SQLite DB
│   ├── modules/              # Nine passive intelligence modules
│   ├── tests/                # Unit and contract tests (mocked, no network I/O)
│   └── utils/                # Shared scan context, redirect-safe HTTP, and IP checks
├── eval/                     # Benchmark scripts, Tranco domain list, and scan records
├── frontend/                 # React application
│   ├── src/
│   │   ├── App.jsx
│   │   ├── components/
│   │   │   ├── landing/
│   │   │   ├── scanning/
│   │   │   ├── results/
│   │   │   ├── layout/
│   │   │   └── ui/
│   │   ├── context/          # Theme state and persistence
│   │   └── lib/              # API, validation, navigation, and semantics
│   ├── package.json
│   ├── vite.config.js
│   └── tailwind.config.js
├── DESIGN_SYSTEM.md
├── PRODUCT.md
├── DECISIONS.md
├── AGENTS.md
├── ROADMAP.md
├── docs/
│   └── ARCHITECTURE.md
└── README.md
```

## Local development

### 1. Start the API

```bash
git clone https://github.com/deakR/hosthunter.git
cd hosthunter/backend

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: enables IP enrichment, Cert Spotter quota, or Gemini AI Brief
cp .env.example .env
# Optional variables: IPINFO_TOKEN, CERTSPOTTER_API_KEY, GEMINI_API_KEY, HOSTHUNTER_MONITOR_DB_PATH

uvicorn main:app --reload
```

The API runs at `http://127.0.0.1:8000` and exposes interactive documentation at `http://127.0.0.1:8000/docs`.

### 2. Start the frontend

In a second terminal, install packages and start Vite.

```bash
cd hosthunter/frontend
npm install
npm run dev
```

The Vite development server runs on port `5173`. By default, the frontend calls `http://127.0.0.1:8000`. Set `VITE_API_URL` in `frontend/.env.local` to use another API endpoint.

```bash
VITE_API_URL=http://127.0.0.1:8000
```

## API

### `POST /scan`

Request body:

```json
{
  "domain": "google.com"
}
```

The response contains the normalized domain, `domainexists`, and results for `dns`, `whois`, `ssl`, `ip`, `website`, `technology`, `cdn`, `email_security`, and `subdomains`, along with `scan_meta`, `module_meta`, `analysis`, and `infrastructure`. When one or more modules fail or time out, an `errors` object identifies those module-level failures while successful results remain in the response.

Example shape:

```json
{
  "domain": "google.com",
  "domainexists": true,
  "dns": {},
  "whois": {},
  "ssl": {},
  "ip": {},
  "website": {},
  "technology": {},
  "cdn": {},
  "email_security": {},
  "subdomains": {},
  "scan_meta": {
    "schema_version": "2",
    "started_at": "2026-11-14T10:00:00Z",
    "duration_seconds": 3.04,
    "deadline_seconds": 20
  },
  "module_meta": {
    "dns": {
      "status": "complete",
      "duration_seconds": 0.18
    }
  },
  "analysis": {
    "version": "1",
    "observations": [],
    "unavailable": []
  },
  "infrastructure": {
    "normalizer_version": "1",
    "domain": "google.com",
    "categories": {}
  },
  "errors": {}
}
```

Subdomain results come concurrently from Cert Spotter and `crt.sh`, keeping independent provider statuses and per-hostname provenance tags (`sources`). They describe certificate-observed names and do not prove that a hostname currently resolves, is reachable, or remains controlled by the domain owner. `CERTSPOTTER_API_KEY` is optional for local evaluation. Provider rate limits and failures remain explicit in `subdomains`, `module_meta`, and `errors`.

Individual module fields vary with the evidence returned by the source. The backend is the source of truth for the response contract.

### `POST /snapshot`

Accepts `{ "scan": <scan_response>, "captured_at": "<optional UTC ISO>" }` and returns a versioned snapshot object with `content_hash`, `normalized`, and `raw`. Interactive ad-hoc snapshots are stored locally in the user's browser (`IndexedDB`) rather than requiring a remote database.

### `POST /compare`

Accepts `{ "first": <snapshot>, "second": <snapshot> }` and runs `backend/analysis/compare.py` locally with zero network requests, returning category states (`unchanged`, `changed`, `partially_comparable`, `unavailable`) and per-field status-aware diffs.

### Monitoring routes (`/monitors`)

- `GET /monitors` returns watched domains, open and acknowledged drift alerts, and recent check logs from local SQLite (`HOSTHUNTER_MONITOR_DB_PATH`, defaulting to `backend/data/monitoring.db`).
- `POST /monitors` adds or updates `{ "domain": "example.com", "interval_minutes": 60 }`.
- `POST /monitors/{monitor_id}/run` executes an immediate scan + `make_snapshot` + `evaluate_monitor_diff` check using deterministic `if-else` rules over `compare.py` (`DMARC`, nameservers, TLS certificate change/expiry, and non-churn routing alerts while withholding incomplete lookups and suppressing Cloudflare edge IP churn).
- `POST /monitors/alerts/{alert_id}/ack` acknowledges an alert; `DELETE /monitors/{monitor_id}` deletes a watched domain and its history.

### Evidence-gated AI routes (`/ai/summarize` and `/ai/chat`)

- `POST /ai/summarize` accepts `{ "scan": <scan>, "comparison": <optional compare>, "alerts": <optional alerts> }` and returns a structured brief via Gemini Free Tier (`gemini-3.5-flash-lite` at temperature `0.0`).
- `POST /ai/chat` accepts `{ "scan": <scan>, "messages": [...], "comparison": <optional>, "alerts": <optional> }` for grounded follow-up Q&A.
- Both routes omit raw `WHOIS`, preserve `unavailable` / `partial` / `Unknown` non-claims, and read `GEMINI_API_KEY` from the backend environment or an optional `X-Gemini-Api-Key` session header.

## Development checks

Run these from `frontend/` before opening a change.

```bash
npm run lint
npm test
npm run build
```

The frontend test command runs the focused tests under `frontend/src/lib/`.

Run the backend tests from `backend/`.

```bash
python -m unittest discover -s tests -t .
```

Backend tests use mocks and fixtures only and make no network requests.

Backend changes must preserve the API contract, partial-result behavior, and explicit uncertainty semantics. Frontend changes must follow `DESIGN_SYSTEM.md` and keep animation independent from the data lifecycle.

For project boundaries and the `/scan` flow, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Product and design guidance live in `PRODUCT.md` and `DESIGN_SYSTEM.md`.

## Design principles

HostHunter uses an editorial, evidence-first interface rather than a terminal-style or cyberpunk visual language:

- serif typography for major narrative moments;
- sans-serif typography for interface hierarchy and explanation;
- monospace typography for returned technical evidence;
- warm ivory, black, copper, and brass accents;
- clear distinctions between returned, unavailable, unknown, and not-detected states;
- responsive layouts and reduced-motion support.

The product helps users inspect public infrastructure without turning incomplete evidence into unsupported conclusions.

## License

See the repository for the current license and project terms.
