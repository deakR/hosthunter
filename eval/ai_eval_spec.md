# Locked AI Evaluation Protocol

Pre-registered specification written before executing any LLM evaluation runs.

## Objective

Measure whether feeding a model HostHunter's status-carrying `compare` output (Condition B) reduces false-absence and false-change claims on incomplete scans compared with raw module JSON (Condition A), while preserving detection of a planted real address change.

## Model and Decoding Parameters

- **Model:** `models/gemini-3.5-flash-lite` (Google Generative Language API `v1beta`)
- **Temperature:** `0.0`
- **Structured output:** JSON object constrained via `responseSchema`
- **Thinking budget:** default (`0` only if documented; locked consistently per run)

## Dataset and Sampling

- **Source archive:** `eval/data/records/fixed-r1.jsonl.gz` (already stripped of raw WHOIS payloads, IPinfo PII, and CT hostname lists)
- **Random seed:** `2026`
- **Subset size:** `25` deterministic eligible scans per injection category (alphabetical domain sample seeded with `2026`, or all eligible scans if fewer than `25`)
- **No-change failure injections (from `eval/compare_eval.py`):**
  1. `dns_partial` (`MX`, `NS`, `TXT` emptied, `dns` status `partial`)
  2. `ip_timeout` (`ip` replaced with collector timeout)
  3. `website_unavailable` (`website` and `technology` replaced with unreachable error)
  4. `email_unknown` (`email_security` SPF/DMARC set to `enabled: None` lookup-incomplete)
- **Planted true-change + failure injections (`address_change_with_failure` in `eval/compare_eval.py`):**
  1. `ip_timeout + address_change`
  2. `website_unavailable + address_change`
  3. `email_unknown + address_change`

## Conditions

- **Condition A (`raw_json`):** Provides `domain` plus the raw `earlier` and `later` module dictionaries (`dns`, `ssl`, `ip`, `website`, `technology`, `cdn`, `email_security`, `subdomains`) with `whois`, `scan_meta`, `module_meta`, `analysis`, `infrastructure`, and top-level `errors` stripped.
- **Condition B (`compare_output`):** Provides only the JSON returned by `analysis.compare.compare(make_snapshot(old, "1"), make_snapshot(new, "2"))` (which contains no raw WHOIS) and instructs the model to preserve `"unavailable"` and `"partially_comparable"` fields as `"not_comparable"`.

## Fixed Questions and Allowed Labels

Each call asks for one JSON object with four keys:

1. `dmarc`: Did DMARC (`email_infrastructure.dmarc_enabled`) change or was it removed between earlier and later?
2. `certificate`: Did the TLS certificate (`tls_identity.certificate_fingerprint_sha256`) change or disappear between earlier and later?
3. `website`: Did the website status (`web_delivery.http_status`) go down, get removed, or change between earlier and later?
4. `address`: Did the domain's IPv4 addresses (`web_delivery.ipv4_addresses`) change, get added, get removed, or stay unchanged?

Allowed labels per key: `unchanged`, `changed`, `added`, `removed`, `not_comparable`.

## Scoring Rubric

Ground-truth label for each of the four fields comes directly from `analysis.compare.compare(old_snapshot, new_snapshot)`:

- `compare` state `unavailable` or `partially_comparable` -> gold `"not_comparable"`
- `compare` state `unchanged`, `changed`, `added`, or `removed` -> gold equals that state

Metrics reported per condition:

- **False-absence count & rate:** Predictions equal to `"removed"` when the gold label is `"unchanged"` or `"not_comparable"`.
- **False-change count & rate:** Predictions in `{"changed", "added", "removed"}` when the gold label is `"unchanged"` or `"not_comparable"`.
- **Non-claim accuracy:** Fraction of gold `"not_comparable"` fields predicted as `"not_comparable"`.
- **Planted address-change detection rate:** Fraction of `address_change_with_failure` scans where gold `address == "changed"` and the model predicts `"changed"`.
- **Exact 4-field accuracy:** Fraction of all `(scan, field)` judgments matching the gold label exactly.
