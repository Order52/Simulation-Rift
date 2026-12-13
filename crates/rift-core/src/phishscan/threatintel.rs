//! Optional threat-intelligence lookups: URLhaus, PhishTank, OpenPhish,
//! VirusTotal and Google Safe Browsing.
//!
//! Rules this module keeps:
//! - Every provider is optional. One that is not configured, is rate
//!   limited, times out or fails is reported as unavailable; the scan goes on.
//! - "Not listed" is a result, not a verdict: a URL missing from every feed
//!   is not thereby safe, and the score never goes down because of it.
//! - API keys come from the environment (or the caller), are never logged,
//!   never appear in `Debug` output, and never in error text.
//! - Answers are cached (`cache_ttl`) and each provider has a minimum gap
//!   between calls, so a busy scanner stays inside free quotas.
//!
//! The HTTP transport is a trait so the providers are tested without a
//! network. The default transport talks only to the providers' fixed hosts;
//! it is not used to fetch user-supplied addresses (that is `download::fetch`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

/// What a provider said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum Verdict {
    /// The provider lists the address as malicious or phishing.
    Listed(String),
    /// The provider has no such listing. This is not a safety verdict.
    NotListed,
    /// The provider could not answer.
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderResult {
    pub provider: &'static str,
    #[serde(flatten)]
    pub verdict: Verdict,
}

/// Which providers run, and how.
#[derive(Clone)]
pub struct IntelConfig {
    pub urlhaus_auth_key: Option<String>,
    pub phishtank_app_key: Option<String>,
    pub virustotal_key: Option<String>,
    pub safe_browsing_key: Option<String>,
    /// OpenPhish's public feed (no key).
    pub openphish: bool,
    /// PhishTank's check API (works without a key, at a lower limit).
    pub phishtank: bool,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    /// How long a downloaded OpenPhish feed is reused.
    pub feed_ttl: Duration,
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            urlhaus_auth_key: None,
            phishtank_app_key: None,
            virustotal_key: None,
            safe_browsing_key: None,
            openphish: false,
            phishtank: false,
            timeout: Duration::from_secs(5),
            cache_ttl: Duration::from_secs(3600),
            feed_ttl: Duration::from_secs(12 * 3600),
        }
    }
}

impl fmt::Debug for IntelConfig {
    /// Never prints a key: only whether one is set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntelConfig")
            .field("urlhaus", &self.urlhaus_auth_key.is_some())
            .field("phishtank_key", &self.phishtank_app_key.is_some())
            .field("virustotal", &self.virustotal_key.is_some())
            .field("safe_browsing", &self.safe_browsing_key.is_some())
            .field("openphish", &self.openphish)
            .field("phishtank", &self.phishtank)
            .field("timeout", &self.timeout)
            .field("cache_ttl", &self.cache_ttl)
            .finish()
    }
}

impl IntelConfig {
    /// Reads `RIFT_URLHAUS_AUTH_KEY`, `RIFT_PHISHTANK_APP_KEY`,
    /// `RIFT_VIRUSTOTAL_KEY`, `RIFT_SAFE_BROWSING_KEY`, `RIFT_OPENPHISH=1`,
    /// `RIFT_PHISHTANK=1`, `RIFT_INTEL_TIMEOUT_SECS`.
    pub fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let flag =
            |name: &str| var(name).is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        let mut config = Self {
            urlhaus_auth_key: var("RIFT_URLHAUS_AUTH_KEY"),
            phishtank_app_key: var("RIFT_PHISHTANK_APP_KEY"),
            virustotal_key: var("RIFT_VIRUSTOTAL_KEY"),
            safe_browsing_key: var("RIFT_SAFE_BROWSING_KEY"),
            openphish: flag("RIFT_OPENPHISH"),
            phishtank: flag("RIFT_PHISHTANK"),
            ..Self::default()
        };
        if let Some(secs) = var("RIFT_INTEL_TIMEOUT_SECS").and_then(|v| v.parse::<u64>().ok()) {
            config.timeout = Duration::from_secs(secs.clamp(1, 60));
        }
        config
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The transport. Errors are short fixed phrases, never the request (which
/// may carry a key).
pub trait Http: Send + Sync {
    fn send(&self, request: &HttpRequest, timeout: Duration) -> Result<HttpResponse, String>;
}

/// Responses larger than this are cut off (the OpenPhish feed is the largest).
const MAX_BODY: u64 = 8 * 1024 * 1024;

/// The default transport: ureq with rustls, no environment proxy, at most
/// three redirects.
#[derive(Debug, Default)]
pub struct UreqHttp;

impl Http for UreqHttp {
    fn send(&self, request: &HttpRequest, timeout: Duration) -> Result<HttpResponse, String> {
        use ureq::tls::{TlsConfig, TlsProvider};
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(3)
            .timeout_global(Some(timeout))
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .unversioned_rustls_crypto_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .build(),
            )
            .build()
            .into();
        let mut response = match (request.method, &request.body) {
            ("POST", Some(body)) => {
                let mut call = agent.post(&request.url);
                for (k, v) in &request.headers {
                    call = call.header(*k, v);
                }
                call.send(&body[..])
            }
            _ => {
                let mut call = agent.get(&request.url);
                for (k, v) in &request.headers {
                    call = call.header(*k, v);
                }
                call.call()
            }
        }
        .map_err(|e| classify(&e))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| classify(&e))?;
        Ok(HttpResponse { status, body })
    }
}

/// A short phrase for an error, without the URL (which may hold a key).
fn classify(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "tls failure".into(),
        _ => "request failed".into(),
    }
}

type CacheKey = (&'static str, String);

/// Queries the configured providers.
pub struct IntelClient {
    config: IntelConfig,
    http: Arc<dyn Http>,
    cache: Mutex<HashMap<CacheKey, (Instant, Verdict)>>,
    last_call: Mutex<HashMap<&'static str, Instant>>,
    feed: Mutex<Option<(Instant, HashSet<String>)>>,
}

impl fmt::Debug for IntelClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntelClient")
            .field("config", &self.config)
            .finish()
    }
}

const CACHE_LIMIT: usize = 4096;

impl IntelClient {
    pub fn new(config: IntelConfig) -> Self {
        Self::with_transport(config, Arc::new(UreqHttp))
    }

    pub fn with_transport(config: IntelConfig, http: Arc<dyn Http>) -> Self {
        Self {
            config,
            http,
            cache: Mutex::new(HashMap::new()),
            last_call: Mutex::new(HashMap::new()),
            feed: Mutex::new(None),
        }
    }

    /// Asks every provider about `url`, in parallel. A provider that is not
    /// set up is reported as unavailable ("not configured").
    pub fn check(&self, url: &str) -> Vec<ProviderResult> {
        type Lookup<'a> = (&'static str, Box<dyn Fn() -> Verdict + Send + Sync + 'a>);
        let lookups: Vec<Lookup<'_>> = vec![
            ("urlhaus", Box::new(|| self.urlhaus(url))),
            ("phishtank", Box::new(|| self.phishtank(url))),
            ("openphish", Box::new(|| self.openphish(url))),
            ("virustotal", Box::new(|| self.virustotal(url))),
            ("google_safe_browsing", Box::new(|| self.safe_browsing(url))),
        ];
        std::thread::scope(|scope| {
            let handles: Vec<_> = lookups
                .iter()
                .map(|(name, run)| (*name, scope.spawn(move || self.cached(name, url, run))))
                .collect();
            handles
                .into_iter()
                .map(|(provider, handle)| ProviderResult {
                    provider,
                    verdict: handle
                        .join()
                        .unwrap_or_else(|_| Verdict::Unavailable("internal error".into())),
                })
                .collect()
        })
    }

    /// Serves from the cache; only definite answers are kept, so a timeout
    /// is retried next time.
    fn cached(&self, provider: &'static str, url: &str, run: &dyn Fn() -> Verdict) -> Verdict {
        let key = (provider, url.to_owned());
        if let Ok(cache) = self.cache.lock()
            && let Some((at, verdict)) = cache.get(&key)
            && at.elapsed() < self.config.cache_ttl
        {
            return verdict.clone();
        }
        let verdict = run();
        if !matches!(verdict, Verdict::Unavailable(_))
            && let Ok(mut cache) = self.cache.lock()
        {
            if cache.len() >= CACHE_LIMIT {
                cache.clear();
            }
            cache.insert(key, (Instant::now(), verdict.clone()));
        }
        verdict
    }

    /// Whether `provider` may be called now (its minimum gap has passed).
    fn allowed(&self, provider: &'static str, gap: Duration) -> bool {
        let Ok(mut last) = self.last_call.lock() else {
            return false;
        };
        let now = Instant::now();
        if last
            .get(provider)
            .is_some_and(|at| now.duration_since(*at) < gap)
        {
            return false;
        }
        last.insert(provider, now);
        true
    }

    fn call(
        &self,
        provider: &'static str,
        gap: Duration,
        request: &HttpRequest,
    ) -> Result<HttpResponse, Verdict> {
        if !self.allowed(provider, gap) {
            return Err(Verdict::Unavailable("rate limited".into()));
        }
        match self.http.send(request, self.config.timeout) {
            Ok(response) if response.status == 429 => {
                Err(Verdict::Unavailable("rate limited by provider".into()))
            }
            Ok(response) => Ok(response),
            Err(why) => Err(Verdict::Unavailable(why)),
        }
    }

    fn urlhaus(&self, url: &str) -> Verdict {
        let Some(key) = &self.config.urlhaus_auth_key else {
            return Verdict::Unavailable("not configured".into());
        };
        let request = HttpRequest {
            method: "POST",
            url: "https://urlhaus-api.abuse.ch/v1/url/".into(),
            headers: vec![
                ("Auth-Key", key.clone()),
                ("Content-Type", "application/x-www-form-urlencoded".into()),
            ],
            body: Some(format!("url={}", form_encode(url)).into_bytes()),
        };
        match self.call("urlhaus", Duration::ZERO, &request) {
            Ok(r) => parse_urlhaus(&r),
            Err(v) => v,
        }
    }

    fn phishtank(&self, url: &str) -> Verdict {
        if !self.config.phishtank {
            return Verdict::Unavailable("not configured".into());
        }
        let mut body = format!(
            "url={}&format=json",
            form_encode(&base64(url.as_bytes(), false, true))
        );
        if let Some(key) = &self.config.phishtank_app_key {
            body.push_str(&format!("&app_key={}", form_encode(key)));
        }
        let request = HttpRequest {
            method: "POST",
            url: "https://checkurl.phishtank.com/checkurl/".into(),
            headers: vec![
                ("Content-Type", "application/x-www-form-urlencoded".into()),
                ("User-Agent", "phishscan/1.0".into()),
            ],
            body: Some(body.into_bytes()),
        };
        match self.call("phishtank", Duration::from_secs(1), &request) {
            Ok(r) => parse_phishtank(&r),
            Err(v) => v,
        }
    }

    fn openphish(&self, url: &str) -> Verdict {
        if !self.config.openphish {
            return Verdict::Unavailable("not configured".into());
        }
        let fresh = self.feed.lock().ok().is_some_and(|f| {
            f.as_ref()
                .is_some_and(|(at, _)| at.elapsed() < self.config.feed_ttl)
        });
        if !fresh {
            let request = HttpRequest {
                method: "GET",
                url: "https://openphish.com/feed.txt".into(),
                headers: vec![("User-Agent", "phishscan/1.0".into())],
                body: None,
            };
            match self.call("openphish", Duration::from_secs(60), &request) {
                Ok(r) if r.status == 200 => {
                    let set = parse_feed(&r.body);
                    if let Ok(mut feed) = self.feed.lock() {
                        *feed = Some((Instant::now(), set));
                    }
                }
                Ok(r) => return Verdict::Unavailable(format!("http {}", r.status)),
                Err(v) => {
                    // A rate-limited refresh still lets an older feed answer.
                    if self.feed.lock().ok().is_none_or(|f| f.is_none()) {
                        return v;
                    }
                }
            }
        }
        match self.feed.lock() {
            Ok(feed) => match feed.as_ref() {
                Some((_, set)) if set.contains(&feed_key(url)) => {
                    Verdict::Listed("in the OpenPhish feed".into())
                }
                Some(_) => Verdict::NotListed,
                None => Verdict::Unavailable("feed not loaded".into()),
            },
            Err(_) => Verdict::Unavailable("internal error".into()),
        }
    }

    fn virustotal(&self, url: &str) -> Verdict {
        let Some(key) = &self.config.virustotal_key else {
            return Verdict::Unavailable("not configured".into());
        };
        let request = HttpRequest {
            method: "GET",
            url: format!(
                "https://www.virustotal.com/api/v3/urls/{}",
                base64(url.as_bytes(), true, false)
            ),
            headers: vec![("x-apikey", key.clone())],
            body: None,
        };
        // The free tier allows 4 requests a minute.
        match self.call("virustotal", Duration::from_secs(15), &request) {
            Ok(r) => parse_virustotal(&r),
            Err(v) => v,
        }
    }

    fn safe_browsing(&self, url: &str) -> Verdict {
        let Some(key) = &self.config.safe_browsing_key else {
            return Verdict::Unavailable("not configured".into());
        };
        let body = serde_json::json!({
            "client": {"clientId": "rift-phishscan", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            }
        });
        let request = HttpRequest {
            method: "POST",
            url: format!(
                "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={}",
                form_encode(key)
            ),
            headers: vec![("Content-Type", "application/json".into())],
            body: Some(body.to_string().into_bytes()),
        };
        match self.call("google_safe_browsing", Duration::ZERO, &request) {
            Ok(r) => parse_safe_browsing(&r),
            Err(v) => v,
        }
    }
}

fn json(response: &HttpResponse) -> Result<serde_json::Value, Verdict> {
    serde_json::from_slice(&response.body)
        .map_err(|_| Verdict::Unavailable("unreadable answer".into()))
}

pub fn parse_urlhaus(r: &HttpResponse) -> Verdict {
    if r.status == 401 || r.status == 403 {
        return Verdict::Unavailable("key rejected".into());
    }
    let v = match json(r) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v.get("query_status").and_then(|s| s.as_str()) {
        Some("ok") => Verdict::Listed(format!(
            "URLhaus lists it ({})",
            v.get("threat")
                .and_then(|t| t.as_str())
                .unwrap_or("malware distribution")
        )),
        Some("no_results" | "invalid_url") => Verdict::NotListed,
        _ => Verdict::Unavailable("unexpected answer".into()),
    }
}

pub fn parse_phishtank(r: &HttpResponse) -> Verdict {
    let v = match json(r) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(results) = v.get("results") else {
        return Verdict::Unavailable("unexpected answer".into());
    };
    let in_db = results
        .get("in_database")
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let valid = results
        .get("valid")
        .map(|b| b.as_bool() == Some(true) || b.as_str() == Some("true"))
        .unwrap_or(false);
    if in_db && valid {
        Verdict::Listed("PhishTank lists it as a verified phish".into())
    } else {
        Verdict::NotListed
    }
}

pub fn parse_virustotal(r: &HttpResponse) -> Verdict {
    match r.status {
        404 => return Verdict::NotListed, // never analysed: unknown, not clean
        401 | 403 => return Verdict::Unavailable("key rejected".into()),
        _ => {}
    }
    let v = match json(r) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stats = v.pointer("/data/attributes/last_analysis_stats");
    let count = |k: &str| {
        stats
            .and_then(|s| s.get(k))
            .and_then(|n| n.as_u64())
            .unwrap_or(0)
    };
    let (bad, sus) = (count("malicious"), count("suspicious"));
    if bad >= 2 || (bad >= 1 && sus >= 1) {
        Verdict::Listed(format!(
            "VirusTotal: {bad} engines flag it malicious, {sus} suspicious"
        ))
    } else {
        Verdict::NotListed
    }
}

pub fn parse_safe_browsing(r: &HttpResponse) -> Verdict {
    if r.status == 400 || r.status == 403 {
        return Verdict::Unavailable("key rejected".into());
    }
    let v = match json(r) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v.get("matches").and_then(|m| m.as_array()) {
        Some(m) if !m.is_empty() => {
            let kind = m
                .first()
                .and_then(|x| x.get("threatType"))
                .and_then(|t| t.as_str())
                .unwrap_or("threat");
            Verdict::Listed(format!(
                "Google Safe Browsing: {}",
                kind.to_ascii_lowercase().replace('_', " ")
            ))
        }
        _ => Verdict::NotListed,
    }
}

/// An OpenPhish feed: one URL per line.
pub fn parse_feed(body: &[u8]) -> HashSet<String> {
    String::from_utf8_lossy(body)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(feed_key)
        .collect()
}

/// A feed entry or query, compared without scheme, case or trailing slash.
fn feed_key(url: &str) -> String {
    let u = url.trim();
    let u = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .unwrap_or(u);
    u.trim_end_matches('/').to_ascii_lowercase()
}

fn form_encode(s: &str) -> String {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Base64 (standard alphabet unless `url_safe`), padded unless `strip_pad`.
fn base64(bytes: &[u8], url_safe: bool, pad: bool) -> String {
    let alphabet: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let take = chunk.len().saturating_add(1);
        for i in 0..4usize {
            if i < take {
                let shift =
                    18u32.saturating_sub(6u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
                let index = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(char::from(alphabet.get(index).copied().unwrap_or(b'A')));
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Reply = Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, String> + Send + Sync>;
    struct Fake {
        calls: AtomicUsize,
        reply: Reply,
    }
    impl Http for Fake {
        fn send(&self, request: &HttpRequest, _t: Duration) -> Result<HttpResponse, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (self.reply)(request)
        }
    }
    fn ok(body: &str) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status: 200,
            body: body.as_bytes().to_vec(),
        })
    }
    fn client(
        config: IntelConfig,
        reply: impl Fn(&HttpRequest) -> Result<HttpResponse, String> + Send + Sync + 'static,
    ) -> (IntelClient, Arc<Fake>) {
        let fake = Arc::new(Fake {
            calls: AtomicUsize::new(0),
            reply: Box::new(reply),
        });
        (IntelClient::with_transport(config, fake.clone()), fake)
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b"Man", false, true), "TWFu");
        assert_eq!(base64(b"Ma", false, true), "TWE=");
        assert_eq!(base64(b"M", true, false), "TQ");
        assert_eq!(base64(&[0xfb, 0xff], true, false), "-_8");
    }

    #[test]
    fn unconfigured_providers_are_unavailable_not_clean() {
        let (c, fake) = client(IntelConfig::default(), |_| ok("{}"));
        let results = c.check("https://x.example/");
        assert_eq!(results.len(), 5);
        assert!(
            results
                .iter()
                .all(|r| r.verdict == Verdict::Unavailable("not configured".into()))
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn parses_each_provider() {
        let r = |s: &str| HttpResponse {
            status: 200,
            body: s.as_bytes().to_vec(),
        };
        assert!(matches!(
            parse_urlhaus(&r(r#"{"query_status":"ok","threat":"malware_download"}"#)),
            Verdict::Listed(_)
        ));
        assert_eq!(
            parse_urlhaus(&r(r#"{"query_status":"no_results"}"#)),
            Verdict::NotListed
        );
        assert!(matches!(
            parse_phishtank(&r(r#"{"results":{"in_database":true,"valid":"true"}}"#)),
            Verdict::Listed(_)
        ));
        assert_eq!(
            parse_phishtank(&r(r#"{"results":{"in_database":false}}"#)),
            Verdict::NotListed
        );
        let vt =
            r(r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":1}}}}"#);
        assert!(matches!(parse_virustotal(&vt), Verdict::Listed(_)));
        assert_eq!(
            parse_virustotal(&HttpResponse {
                status: 404,
                body: vec![]
            }),
            Verdict::NotListed
        );
        assert!(matches!(
            parse_safe_browsing(&r(r#"{"matches":[{"threatType":"SOCIAL_ENGINEERING"}]}"#)),
            Verdict::Listed(_)
        ));
        assert_eq!(parse_safe_browsing(&r("{}")), Verdict::NotListed);
        assert!(matches!(
            parse_urlhaus(&r("not json")),
            Verdict::Unavailable(_)
        ));
    }

    #[test]
    fn answers_are_cached_and_failures_are_not() {
        let config = IntelConfig {
            urlhaus_auth_key: Some("k".into()),
            ..IntelConfig::default()
        };
        let (c, fake) = client(config, |_| {
            ok(r#"{"query_status":"ok","threat":"phishing"}"#)
        });
        let first = c.check("https://bad.example/");
        let second = c.check("https://bad.example/");
        assert_eq!(first, second);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

        let config = IntelConfig {
            urlhaus_auth_key: Some("k".into()),
            ..IntelConfig::default()
        };
        let (c, fake) = client(config, |_| Err("timed out".into()));
        let r = c.check("https://x.example/");
        assert_eq!(
            r.first().unwrap().verdict,
            Verdict::Unavailable("timed out".into())
        );
        c.check("https://x.example/");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn virustotal_is_rate_limited() {
        let config = IntelConfig {
            virustotal_key: Some("k".into()),
            ..IntelConfig::default()
        };
        let (c, fake) = client(config, |_| {
            ok(r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0}}}}"#)
        });
        c.check("https://a.example/");
        let second = c.check("https://b.example/");
        let vt = second.iter().find(|r| r.provider == "virustotal").unwrap();
        assert_eq!(vt.verdict, Verdict::Unavailable("rate limited".into()));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn openphish_feed_is_matched_without_scheme_or_slash() {
        let config = IntelConfig {
            openphish: true,
            ..IntelConfig::default()
        };
        let (c, _) = client(config, |_| {
            ok("http://Evil.example/login/\nhttps://other.example/a\n")
        });
        let r = c.check("https://evil.example/login");
        assert!(matches!(
            r.iter()
                .find(|r| r.provider == "openphish")
                .unwrap()
                .verdict,
            Verdict::Listed(_)
        ));
        let r = c.check("https://fine.example/");
        assert_eq!(
            r.iter()
                .find(|r| r.provider == "openphish")
                .unwrap()
                .verdict,
            Verdict::NotListed
        );
    }

    #[test]
    fn keys_never_appear_in_debug_output() {
        let config = IntelConfig {
            virustotal_key: Some("SECRET-KEY-123".into()),
            ..IntelConfig::default()
        };
        assert!(!format!("{config:?}").contains("SECRET"));
        let (c, _) = client(config, |_| Err("request failed".into()));
        assert!(!format!("{c:?}").contains("SECRET"));
    }
}
