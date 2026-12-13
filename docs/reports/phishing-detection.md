# Phishing detection engine (`rift_core::phishscan`)

Added on top of the existing heuristics (`heuristics.rs`, `policy.rs`), which are unchanged apart from one fix (digits stuck to a brand name, e.g. `microsoft365-login`). The new module is additive: `rift_core::phishscan::Scanner`.

## What it does

| Layer | Module | Needs network | Notes |
|---|---|---|---|
| Address analysis | `lexical` | no | Registrable domain from the Public Suffix List (`domain`), brand registry (`data/brand_registry.txt`, 44 brands, one line each), Damerau-Levenshtein + Jaro-Winkler + look-alike/UTS #39 skeleton matching (`similarity`), brand-in-subdomain, brand+lure, homograph/mixed-script/punycode, userinfo, IP forms, ports, encoding, redirect parameters, shorteners, risky extensions, shared hosting |
| Threat intelligence | `threatintel` | yes, optional | URLhaus, PhishTank, OpenPhish, VirusTotal, Google Safe Browsing. Cache, per-provider rate limit, timeouts, parallel queries, graceful fallback |
| Infrastructure | `infra` | yes, optional | DNS (with deadline), RDAP registration age, private-address detection |
| Redirects and page | `mod.rs` + `content` | yes, optional | `download::trace` / `download::fetch` (existing SSRF-safe fetcher: per-hop destination checks, no cookies, size and time caps). HTML is parsed as text; nothing is executed or submitted |
| Request log | `content::RequestEntry` | with page | Every resource the page asks the browser to load (script, iframe, image, stylesheet, media, form target, meta refresh) plus each redirect hop, marked first/third party |
| Scoring | `score` | no | 0-100, groups combined as a noisy-OR, signals inside a group discounted (no double counting), confirmed feed listing sets a floor, confidence and unavailable checks reported |

Brand-owned domains are decided by exact registrable-domain ownership: `login.microsoftonline.com` is Microsoft's, `microsoft-login.example` and `microsoft.com.evil.example` are not. A brand word alone on an unrelated domain scores about 30 (suspicious), never "likely malicious".

A URL missing from every feed is not safe: "not listed" never lowers a score, and a low score is reported with "not proof the site is safe" and the list of checks that did not run.

## Configuration

Everything external is off unless configured. Keys come from the environment and never appear in logs, errors or `Debug` output.

| Variable | Effect |
|---|---|
| `RIFT_URLHAUS_AUTH_KEY` | enables URLhaus |
| `RIFT_PHISHTANK=1`, `RIFT_PHISHTANK_APP_KEY` | enables PhishTank (key optional) |
| `RIFT_OPENPHISH=1` | enables the public OpenPhish feed (cached 12 h) |
| `RIFT_VIRUSTOTAL_KEY` | enables VirusTotal (15 s minimum gap: free tier) |
| `RIFT_SAFE_BROWSING_KEY` | enables Google Safe Browsing v4 |
| `RIFT_INTEL_TIMEOUT_SECS` | per-request timeout, 1-60 (default 5) |

Add a brand: append `Name | token,token | official.domain,other.domain` to `crates/rift-core/data/brand_registry.txt`, or `BrandDb::extend(text)` at runtime. Thresholds: `Scanner::with_thresholds`.

```sh
cargo run -p rift-core --example phishscan -- https://paypal.com.account-update.example
cargo run -p rift-core --example phishscan -- --online --json https://example.org   # adds the request log
```

## Measured (offline, address only)

`cargo test -p rift-core --test phish_eval -- --nocapture` (debug build, this machine). Evaluation set: 101 URLs (58 phishing), domain-disjoint from the calibration set (60/61).

| engine | accuracy | precision | recall | F1 | FPR | FNR |
|---|---|---|---|---|---|---|
| before (old heuristics, Warn) | 0.782 | 0.974 | 0.638 | 0.771 | 0.023 | 0.362 |
| after (threshold 20) | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 |

Latency per URL, offline: p50 about 1.2 ms, p95 about 1.9 ms (debug build, includes the old engine's work only in the comparison, not here).

**These numbers are optimistic and must not be read as real-world accuracy.**
- Both datasets are small, synthetic, and written by the same people who wrote the detector.
- After the first run, the detector was changed to fix the misses on the evaluation set (three-letter brands such as `dhl`, an unregistered brand, `%`-encoded path words, two missing official domains). That evaluation set is therefore no longer held out; the first-run result was recall 0.949, FPR 0.040.
- No machine-learning model was trained for this module, so there is no train/test leakage from it; domain-level leakage between the two sets is tested (`sets_share_no_domain`).
- Detection of brands not in the registry relies on lure words and structure only, and is weaker.
- No authorised real phishing feed was available offline. Measure on one with `RIFT_EVAL_CSV=path/to/label,url.csv`.

## Limitations

- TLS: only "the certificate did not validate" (from the page fetch) is used. Issuer, age and SAN inspection are not implemented.
- Visual similarity (logo and layout hashing) is not implemented; it needs a renderer, which belongs in the sealed browser. The page check looks at title, headings, image names and form behaviour instead.
- RDAP depends on the public `rdap.org` bootstrap and registries' rate limits; failures are reported as unavailable.
- Page analysis reads server-rendered HTML only: content built by scripts is not seen, because scripts are never run.
- The Android UI is not changed: the request log and score are available in the Rust API and the example CLI, not yet in the Compose screens. Android builds were not run.
