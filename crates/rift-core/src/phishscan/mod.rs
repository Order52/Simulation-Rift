//! A multilayer, explainable phishing scanner.
//!
//! Layers, each independent and each able to be absent:
//!
//! 1. [`lexical`]: the address alone (Public Suffix List ownership, brand
//!    registry, lookalikes, homographs, obfuscation). Always runs, needs no
//!    network, so it works on brand-new sites and when DNS fails.
//! 2. [`threatintel`]: URLhaus, PhishTank, OpenPhish, VirusTotal, Safe
//!    Browsing. Optional, cached, rate limited.
//! 3. [`infra`]: DNS and RDAP registration age. Supporting evidence only.
//! 4. Redirect tracing and page [`content`] analysis, through
//!    `download::trace` / `download::fetch`, which refuse private and local
//!    destinations on every hop (SSRF, DNS rebinding), cap size and time,
//!    and never send cookies. Pages are read as text; nothing is executed or
//!    submitted.
//!
//! [`score`] combines the signals. A scan that could not run a layer says so
//! in [`Report::unavailable`]; a low score never means "safe".
//!
//! Detection of unseen phishing relies on the lexical, infrastructure and
//! content layers. Feeds only add what others already know.

pub mod brands;
pub mod content;
pub mod domain;
pub mod infra;
pub mod lexical;
pub mod score;
pub mod similarity;
pub mod threatintel;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use self::brands::BrandDb;
use self::lexical::BrandMatch;
use self::score::{Classification, Confidence, Group, Signal, Thresholds};
use self::threatintel::{Http, IntelClient, IntelConfig, ProviderResult, UreqHttp, Verdict};
use crate::download::{self, DownloadPolicy, TraceEnd};

const USER_AGENT: &str = "Mozilla/5.0 (compatible; RiftScanner/1.0)";

/// Which online layers to run. Everything is off by default: `Online::none()`
/// is the offline, address-only scan.
#[derive(Debug, Clone, Copy, Default)]
pub struct Online {
    pub intel: bool,
    pub dns: bool,
    pub rdap: bool,
    pub redirects: bool,
    pub page: bool,
}

impl Online {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn all() -> Self {
        Self {
            intel: true,
            dns: true,
            rdap: true,
            redirects: true,
            page: true,
        }
    }
}

/// A check that did not run or did not finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unavailable {
    pub check: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub rule: &'static str,
    pub group: Group,
    pub weight: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub url: String,
    pub classification: Classification,
    pub score: u8,
    pub confidence: Confidence,
    /// The brand the address is, or imitates.
    pub brand: Option<BrandMatch>,
    /// The real owner's name for the address, from the Public Suffix List.
    pub registrable_domain: Option<String>,
    pub rules: Vec<Rule>,
    pub threat_intel: Vec<ProviderResult>,
    /// Plain-language reasons, strongest first, then the summary.
    pub explanations: Vec<String>,
    pub unavailable: Vec<Unavailable>,
    pub checks_completed: usize,
    pub checks_requested: usize,
    /// Redirect destination, if the link led elsewhere.
    pub final_url: Option<String>,
    /// Every request seen: redirect hops, then everything the page asks for.
    pub request_log: Vec<content::RequestEntry>,
    pub elapsed_micros: u128,
}

pub struct Scanner {
    brands: BrandDb,
    thresholds: Thresholds,
    intel: Option<IntelClient>,
    http: Arc<dyn Http>,
    policy: DownloadPolicy,
    clock: fn() -> i64,
}

impl std::fmt::Debug for Scanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scanner")
            .field("brands", &self.brands.brands().len())
            .field("thresholds", &self.thresholds)
            .field("intel", &self.intel)
            .finish()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner {
    /// The shipped brand registry, default thresholds, no intel providers.
    pub fn new() -> Self {
        Self {
            brands: BrandDb::shipped(),
            thresholds: Thresholds::default(),
            intel: None,
            http: Arc::new(UreqHttp),
            policy: DownloadPolicy {
                max_redirects: 6,
                connect_timeout: Duration::from_secs(5),
                response_timeout: Duration::from_secs(8),
                total_timeout: Duration::from_secs(20),
                ..DownloadPolicy::default()
            },
            clock: now_unix,
        }
    }

    pub fn with_brands(mut self, brands: BrandDb) -> Self {
        self.brands = brands;
        self
    }

    pub fn with_thresholds(mut self, thresholds: Thresholds) -> Self {
        self.thresholds = thresholds;
        self
    }

    pub fn with_intel(mut self, config: IntelConfig) -> Self {
        self.intel = Some(IntelClient::new(config));
        self
    }

    /// Uses a custom intel client (tests, or a shared cache).
    pub fn with_intel_client(mut self, client: IntelClient) -> Self {
        self.intel = Some(client);
        self
    }

    pub fn with_http(mut self, http: Arc<dyn Http>) -> Self {
        self.http = http;
        self
    }

    pub fn brands(&self) -> &BrandDb {
        &self.brands
    }

    /// The address-only scan: no network of any kind.
    pub fn scan_offline(&self, raw: &str) -> Report {
        self.scan(raw, Online::none())
    }

    pub fn scan(&self, raw: &str, online: Online) -> Report {
        let started = Instant::now();
        let lex = lexical::analyze(raw, &self.brands);
        let mut signals = lex.signals.clone();
        let mut unavailable = Vec::new();
        let mut threat_intel = Vec::new();
        let (mut requested, mut completed) = (1usize, 1usize);
        let mut final_url = None;
        let mut request_log: Vec<content::RequestEntry> = Vec::new();

        if let Some(error) = &lex.error {
            signals.push(Signal::new(
                "unparseable-url",
                Group::Structure,
                0.3,
                format!("The address could not be read as a web address ({error}), so it could not be checked properly."),
            ));
            unavailable.push(Unavailable {
                check: "lexical".into(),
                reason: format!("unparseable address: {error}"),
            });
            completed = 0;
        } else {
            let official = lex.brand.as_ref().is_some_and(|b| b.official);
            let registrable = lex.domain.as_ref().map(|d| d.registrable.clone());
            let ip_host = lex.domain.is_none()
                && lex
                    .host
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
            let mut check = |name: &str, run: &mut dyn FnMut() -> Result<Vec<Signal>, String>| {
                requested = requested.saturating_add(1);
                match run() {
                    Ok(found) => {
                        completed = completed.saturating_add(1);
                        signals.extend(found);
                    }
                    Err(reason) => unavailable.push(Unavailable {
                        check: name.into(),
                        reason,
                    }),
                }
            };

            if online.intel {
                check("threat intelligence", &mut || match &self.intel {
                    None => Err("no provider configured".into()),
                    Some(client) => {
                        threat_intel = client.check(raw);
                        intel_signals(&threat_intel)
                    }
                });
            }
            if online.dns {
                check(
                    "dns",
                    &mut || match infra::resolve(&lex.host, Duration::from_secs(4)) {
                        dns @ (infra::Dns::Resolved(_) | infra::Dns::NotFound) => {
                            Ok(infra::dns_signals(&dns))
                        }
                        infra::Dns::Failed(why) => Err(why),
                    },
                );
            }
            if online.rdap
                && !official
                && !ip_host
                && let Some(domain) = registrable.clone()
            {
                {
                    check(
                        "registration age (RDAP)",
                        &mut || match infra::rdap_age_days(
                            &*self.http,
                            &domain,
                            Duration::from_secs(6),
                            (self.clock)(),
                        ) {
                            Ok(Some(days)) => Ok(infra::age_signal(days).into_iter().collect()),
                            Ok(None) => Err("registry returned no registration date".into()),
                            Err(why) => Err(why),
                        },
                    );
                }
            }
            let cancel = AtomicBool::new(false);
            let mut page_url = raw.to_owned();
            if online.redirects {
                check("redirect chain", &mut || {
                    let trace = download::trace(raw, &self.policy, USER_AGENT, &cancel, |_| true);
                    let mut found = Vec::new();
                    request_log.extend(trace.hops.iter().map(|h| content::RequestEntry {
                        kind: "redirect",
                        url: h.url.clone(),
                        third_party: false,
                        status: h.status,
                    }));
                    if trace.hops.len() > 3 {
                        found.push(Signal::new(
                            "long-redirect-chain",
                            Group::Structure,
                            0.15,
                            format!(
                                "The link passes through {} addresses before it arrives.",
                                trace.hops.len()
                            ),
                        ));
                    }
                    if let Some(last) = trace.hops.last().filter(|h| h.url != raw) {
                        final_url = Some(last.url.clone());
                        page_url.clone_from(&last.url);
                        let landing = self.scan_offline(&last.url);
                        if landing.score >= self.thresholds.suspicious {
                            found.push(Signal::new(
                                "redirects-to-suspicious-site",
                                Group::Structure,
                                (f64::from(landing.score) / 100.0).min(0.8),
                                format!(
                                    "The link redirects to {}, which looks suspicious itself.",
                                    crate::text::escape_for_display(&last.url)
                                ),
                            ));
                        }
                    }
                    match trace.end {
                        TraceEnd::Failed(e) => Err(e.to_string()),
                        _ => Ok(found),
                    }
                });
            }
            if online.page {
                check("page content", &mut || {
                    let bytes = download::fetch(
                        &page_url,
                        &self.policy,
                        USER_AGENT,
                        content::MAX_HTML_BYTES as u64,
                        &cancel,
                    )
                    .or_else(|e| match e {
                        // A truncated read is fine: the first part is what is analysed.
                        download::DownloadError::TooLarge(_) => Ok(Vec::new()),
                        other => Err(other),
                    });
                    match bytes {
                        Ok(bytes) => {
                            let html = String::from_utf8_lossy(&bytes);
                            let Ok(url) = url::Url::parse(&page_url) else {
                                return Err("final address not parseable".into());
                            };
                            let owner = registrable
                                .as_deref()
                                .and_then(|r| self.brands.owner_of(r))
                                .map(|b| b.name.clone());
                            let (summary, found) =
                                content::analyze(&html, &url, &self.brands, owner.as_deref());
                            request_log.extend(summary.requests);
                            Ok(found)
                        }
                        Err(e) => {
                            let why = e.to_string();
                            let lower = why.to_ascii_lowercase();
                            if lower.contains("certificate") || lower.contains("unknownissuer") {
                                Ok(vec![Signal::new(
                                    "tls-certificate-invalid",
                                    Group::Infrastructure,
                                    0.3,
                                    "The site's certificate did not validate. (Certificate issuer and age are not inspected.)",
                                )])
                            } else {
                                Err(why)
                            }
                        }
                    }
                });
            }
        }

        let score = score::combine(&signals);
        let classification = self.thresholds.classify(score);
        let confidence = score::confidence(&signals, completed, requested);
        let mut ordered = signals.clone();
        ordered.sort_by(|a, b| b.weight.total_cmp(&a.weight));
        let mut explanations: Vec<String> = ordered.iter().map(|s| s.explanation.clone()).collect();
        explanations.push(summary(classification, completed, requested, &unavailable));
        Report {
            url: raw.to_owned(),
            classification,
            score,
            confidence,
            brand: lex.brand,
            registrable_domain: lex.domain.map(|d| d.registrable),
            rules: ordered
                .into_iter()
                .map(|s| Rule {
                    rule: s.rule,
                    group: s.group,
                    weight: s.weight,
                    explanation: s.explanation,
                })
                .collect(),
            threat_intel,
            explanations,
            unavailable,
            checks_completed: completed,
            checks_requested: requested,
            final_url,
            request_log,
            elapsed_micros: started.elapsed().as_micros(),
        }
    }
}

/// Listings become signals; "not listed" and "unavailable" add nothing.
/// Err only if no provider could answer at all.
fn intel_signals(results: &[ProviderResult]) -> Result<Vec<Signal>, String> {
    let answered = results
        .iter()
        .filter(|r| !matches!(r.verdict, Verdict::Unavailable(_)))
        .count();
    if answered == 0 {
        let why = results
            .iter()
            .find_map(|r| match &r.verdict {
                Verdict::Unavailable(w) if w != "not configured" => Some(w.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "no provider configured".into());
        return Err(why);
    }
    Ok(results
        .iter()
        .filter_map(|r| match &r.verdict {
            Verdict::Listed(detail) => {
                let s = Signal::new(
                    "threat-feed-listing",
                    Group::Intel,
                    if r.provider == "virustotal" {
                        0.8
                    } else {
                        0.95
                    },
                    format!("{detail} ({}).", r.provider.replace('_', " ")),
                );
                Some(if r.provider == "virustotal" {
                    s
                } else {
                    s.confirmed()
                })
            }
            _ => None,
        })
        .collect())
}

fn summary(
    class: Classification,
    completed: usize,
    requested: usize,
    unavailable: &[Unavailable],
) -> String {
    let mut text = format!(
        "{}: {completed} of {requested} checks completed.",
        class.label()
    );
    if class == Classification::LowRisk {
        text.push_str(
            " No indicators were found by the checks that ran. This is not proof the site is safe.",
        );
    }
    if !unavailable.is_empty() {
        text.push_str(" Not checked: ");
        text.push_str(
            &unavailable
                .iter()
                .map(|u| format!("{} ({})", u.check, u.reason))
                .collect::<Vec<_>>()
                .join(", "),
        );
        text.push('.');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_scan_reports_what_it_did_not_check() {
        let r = Scanner::new().scan_offline("https://paypal-verify.example/login");
        assert!(r.score >= 40, "{r:#?}");
        assert_eq!(r.brand.as_ref().unwrap().brand, "PayPal");
        assert_eq!(
            r.registrable_domain.as_deref(),
            Some("paypal-verify.example")
        );
        assert_eq!(r.confidence, Confidence::Medium);
        assert!(r.explanations.last().unwrap().contains("1 of 1"));
    }

    #[test]
    fn a_clean_offline_scan_is_never_called_safe() {
        let r = Scanner::new().scan_offline("https://www.example.org/");
        assert_eq!(r.classification, Classification::LowRisk);
        assert_eq!(r.confidence, Confidence::Low);
        assert!(r.explanations.last().unwrap().contains("not proof"));
    }

    #[test]
    fn official_domains_are_recognised_not_flagged() {
        let r = Scanner::new().scan_offline("https://login.microsoftonline.com/common/oauth2");
        assert_eq!(r.score, 0, "{r:#?}");
        assert!(r.brand.unwrap().official);
    }

    #[test]
    fn unavailable_intel_is_reported() {
        let r = Scanner::new().scan(
            "https://paypal-verify.example/",
            Online {
                intel: true,
                ..Online::none()
            },
        );
        assert!(
            r.unavailable
                .iter()
                .any(|u| u.check == "threat intelligence")
        );
    }

    #[test]
    fn malformed_input_is_inconclusive_not_clean() {
        for bad in [
            "",
            "not a url",
            "http://",
            "javascript:alert(1)",
            "https://exa mple.com",
        ] {
            let r = Scanner::new().scan_offline(bad);
            assert!(r.score >= 20, "{bad:?} -> {}", r.score);
            assert_eq!(r.confidence, Confidence::Low);
        }
    }
}
