//! Page-content analysis over HTML text.
//!
//! The page is only ever read as text: no script runs, no form is submitted,
//! nothing it points to is fetched. The regexes are from the `regex` crate,
//! which matches in linear time, so a hostile page cannot make them slow;
//! the caller caps how much HTML is read.
//!
//! Visual similarity (logos, layout) is not computed: it needs rendering,
//! which belongs in the sealed browser. What is checked instead is what the
//! page says about itself (title, headings, image names) against who owns
//! the address.

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

use super::brands::BrandDb;
use super::domain;
use super::score::{Group, Signal};
use crate::text::escape_for_display;

/// Most HTML bytes examined.
pub const MAX_HTML_BYTES: usize = 512 * 1024;

#[allow(clippy::expect_used)] // every pattern is a literal below, compiled by the tests
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("literal regex pattern")
}

static TAG: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?is)<(input|form|iframe|script|a|img|meta|link|source|embed|video|audio)\b([^>]*)>")
});
static ATTR: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?is)([a-z][a-z0-9:_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
static TITLE: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)<title[^>]*>(.*?)</title>"));
static HEADING: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)<h1[^>]*>(.*?)</h1>"));
static ANCHOR: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)<a\b([^>]*)>(.*?)</a>"));
static STRIP: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)<[^>]*>"));
static OBFUSCATED_JS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(eval\s*\(\s*(atob|unescape)|document\.write\s*\(\s*unescape|fromcharcode(\s*\.\s*apply)?\s*\(|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){12,})",
    )
});
static JS_REDIRECT: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(window\.|document\.)?location(\.href|\.replace\s*\()?\s*=?\s*\(?\s*['\x22]https?://")
});
static CONTEXT_MENU: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(oncontextmenu\s*=\s*['\x22]?\s*return\s+false|addEventListener\(\s*['\x22]contextmenu)",
    )
});

/// What the page is, as text.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PageSummary {
    pub title: String,
    pub has_password: bool,
    pub has_payment: bool,
    pub forms: usize,
    /// Every request the page asks the browser to make, in page order.
    pub requests: Vec<RequestEntry>,
}

/// Most log entries kept per page.
pub const MAX_LOG_ENTRIES: usize = 500;

/// One request a page asks for (nothing here was sent: the page is only read).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RequestEntry {
    /// `script`, `iframe`, `image`, `stylesheet`, `media`, `form-submit`,
    /// `meta-refresh` or `redirect`.
    pub kind: &'static str,
    pub url: String,
    /// The registrable domain is not the page's own.
    pub third_party: bool,
    /// Redirect hops: the HTTP status the hop answered, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

fn note(log: &mut Vec<RequestEntry>, page: &Url, own: &str, kind: &'static str, raw: &str) {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') || log.len() >= MAX_LOG_ENTRIES {
        return;
    }
    if let Ok(target) = page.join(raw)
        && matches!(
            target.scheme(),
            "http" | "https" | "data" | "mailto" | "ftp"
        )
    {
        let third_party = registrable_of(&target).is_some_and(|h| h != own);
        // Inline data: URIs are logged by kind only; their bytes are not.
        let url = if target.scheme() == "data" {
            "data: (inline)".to_owned()
        } else {
            target.to_string()
        };
        log.push(RequestEntry {
            kind,
            url,
            third_party,
            status: None,
        });
    }
}

fn attrs(text: &str) -> Vec<(String, String)> {
    ATTR.captures_iter(text)
        .map(|c| {
            let value = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map_or("", |m| m.as_str());
            (
                c.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase(),
                value.to_owned(),
            )
        })
        .collect()
}

fn get<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn text_of(html: &str) -> String {
    STRIP
        .replace_all(html, " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn registrable_of(url: &Url) -> Option<String> {
    domain::split(&url.host_str()?.to_ascii_lowercase()).map(|d| d.registrable)
}

/// Whether the attributes make an element invisible or tiny.
fn hidden(attrs: &[(String, String)]) -> bool {
    let style = get(attrs, "style")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .replace(' ', "");
    let tiny = |name: &str| {
        get(attrs, name)
            .and_then(|v| v.trim_end_matches("px").parse::<u32>().ok())
            .is_some_and(|n| n <= 1)
    };
    style.contains("display:none")
        || style.contains("visibility:hidden")
        || style.contains("opacity:0")
        || tiny("width")
        || tiny("height")
        || get(attrs, "hidden").is_some()
}

/// Analyses `html` served from `page`. `owner` is the brand that really owns
/// the page's registrable domain, if any.
pub fn analyze(
    html: &str,
    page: &Url,
    brands: &BrandDb,
    owner: Option<&str>,
) -> (PageSummary, Vec<Signal>) {
    let mut end = html.len().min(MAX_HTML_BYTES);
    while !html.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let html = html.get(..end).unwrap_or_default();
    let own = registrable_of(page).unwrap_or_default();
    let mut signals = Vec::new();
    let mut summary = PageSummary::default();

    let mut other_form_hosts = Vec::new();
    let mut hidden_frames = 0usize;
    let mut foreign_frames = 0usize;
    let mut foreign_scripts = std::collections::BTreeSet::new();
    let mut insecure_form = false;
    let mut empty_action = false;
    let mut brand_images = Vec::new();

    for cap in TAG.captures_iter(html) {
        let tag = cap.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
        let a = attrs(cap.get(2).map_or("", |m| m.as_str()));
        match tag.as_str() {
            "input" => {
                let kind = get(&a, "type").unwrap_or("text").to_ascii_lowercase();
                let hint = format!(
                    "{} {} {}",
                    get(&a, "name").unwrap_or_default(),
                    get(&a, "id").unwrap_or_default(),
                    get(&a, "autocomplete").unwrap_or_default()
                )
                .to_ascii_lowercase();
                if kind == "password" {
                    summary.has_password = true;
                }
                if [
                    "cc-number",
                    "cardnumber",
                    "card-number",
                    "card_number",
                    "cvv",
                    "cvc",
                    "iban",
                    "ssn",
                ]
                .iter()
                .any(|k| hint.contains(k))
                {
                    summary.has_payment = true;
                }
            }
            "link" => {
                let rel = get(&a, "rel").unwrap_or_default().to_ascii_lowercase();
                if ["stylesheet", "icon", "preload", "prefetch", "modulepreload"]
                    .iter()
                    .any(|r| rel.contains(r))
                {
                    note(
                        &mut summary.requests,
                        page,
                        &own,
                        "stylesheet",
                        get(&a, "href").unwrap_or_default(),
                    );
                }
            }
            "source" | "embed" | "video" | "audio" => {
                note(
                    &mut summary.requests,
                    page,
                    &own,
                    "media",
                    get(&a, "src").unwrap_or_default(),
                );
            }
            "form" => {
                summary.forms = summary.forms.saturating_add(1);
                let action = get(&a, "action").unwrap_or_default().trim();
                note(&mut summary.requests, page, &own, "form-submit", action);
                if action.is_empty() || action == "#" {
                    empty_action = true;
                } else if let Ok(target) = page.join(action) {
                    if matches!(target.scheme(), "http") && page.scheme() == "https" {
                        insecure_form = true;
                    }
                    if matches!(target.scheme(), "http" | "https")
                        && let Some(host) = registrable_of(&target)
                        && host != own
                    {
                        other_form_hosts.push(host);
                    } else if target.scheme() == "mailto" {
                        other_form_hosts.push("a mail address".to_owned());
                    }
                }
            }
            "iframe" => {
                note(
                    &mut summary.requests,
                    page,
                    &own,
                    "iframe",
                    get(&a, "src").unwrap_or_default(),
                );
                let foreign = get(&a, "src")
                    .and_then(|s| page.join(s).ok())
                    .and_then(|u| registrable_of(&u))
                    .is_some_and(|h| h != own);
                if hidden(&a) {
                    hidden_frames = hidden_frames.saturating_add(1);
                } else if foreign {
                    foreign_frames = foreign_frames.saturating_add(1);
                }
            }
            "script" => {
                note(
                    &mut summary.requests,
                    page,
                    &own,
                    "script",
                    get(&a, "src").unwrap_or_default(),
                );
                if let Some(host) = get(&a, "src")
                    .and_then(|s| page.join(s).ok())
                    .and_then(|u| registrable_of(&u))
                    && host != own
                {
                    foreign_scripts.insert(host);
                }
            }
            "img" => {
                note(
                    &mut summary.requests,
                    page,
                    &own,
                    "image",
                    get(&a, "src").unwrap_or_default(),
                );
                let hay = format!(
                    "{} {}",
                    get(&a, "alt").unwrap_or_default(),
                    get(&a, "src").unwrap_or_default()
                )
                .to_ascii_lowercase();
                brand_images.push(hay);
            }
            "meta" => {
                if get(&a, "http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
                    && let Some(content) = get(&a, "content")
                    && let Some((_, rest)) = content.to_ascii_lowercase().split_once("url=")
                    && {
                        note(
                            &mut summary.requests,
                            page,
                            &own,
                            "meta-refresh",
                            rest.trim_matches(['\'', '"', ' ']),
                        );
                        true
                    }
                    && let Some((_, rest)) = content.to_ascii_lowercase().split_once("url=")
                    && let Ok(target) = page.join(rest.trim_matches(['\'', '"', ' ']))
                    && registrable_of(&target).is_some_and(|h| h != own)
                {
                    signals.push(Signal::new(
                        "meta-refresh-elsewhere",
                        Group::Content,
                        0.3,
                        "The page automatically sends the visitor to another site.",
                    ));
                }
            }
            _ => {}
        }
    }

    summary.title = TITLE
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| text_of(m.as_str()))
        .unwrap_or_default()
        .chars()
        .take(120)
        .collect();
    let heading = HEADING
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| text_of(m.as_str()))
        .unwrap_or_default();

    // Who the page says it is, against who owns the address.
    let claims = format!("{} {}", summary.title, heading).to_ascii_lowercase();
    let claimed = brands.brands().iter().find(|b| {
        b.tokens.iter().filter(|t| t.len() >= 4).any(|t| {
            claims
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == t)
        })
    });
    let asks = summary.has_password || summary.has_payment;
    if let Some(brand) = claimed
        && owner != Some(brand.name.as_str())
    {
        let ask = if summary.has_payment {
            "payment details"
        } else {
            "a password"
        };
        signals.push(if asks {
            Signal::new(
                "page-claims-brand",
                Group::Content,
                0.65,
                format!(
                    "The page names itself {} and asks for {ask}, but the address is {}.",
                    escape_for_display(&brand.name),
                    escape_for_display(&own)
                ),
            )
        } else {
            Signal::new(
                "page-names-brand",
                Group::Content,
                0.12,
                format!(
                    "The page names itself {}, but the address is {}.",
                    escape_for_display(&brand.name),
                    escape_for_display(&own)
                ),
            )
        });
        if brand_images.iter().any(|h| {
            brand
                .tokens
                .iter()
                .any(|t| t.len() >= 4 && h.contains(t.as_str()))
        }) {
            signals.push(Signal::new(
                "brand-imagery",
                Group::Content,
                0.2,
                format!(
                    "The page shows images named after {} on a site that is not {}'s.",
                    escape_for_display(&brand.name),
                    escape_for_display(&brand.name)
                ),
            ));
        }
    }
    if summary.has_password && page.scheme() == "http" {
        signals.push(Signal::new(
            "password-without-tls",
            Group::Content,
            0.3,
            "The page asks for a password over an unencrypted connection.",
        ));
    }
    if asks && let Some(host) = other_form_hosts.first() {
        signals.push(Signal::new(
            "form-to-other-site",
            Group::Content,
            0.45,
            format!(
                "The form that asks for private details sends them to {}, not to this site.",
                escape_for_display(host)
            ),
        ));
    }
    if asks && insecure_form {
        signals.push(Signal::new(
            "form-over-http",
            Group::Content,
            0.3,
            "The form sends private details without encryption.",
        ));
    }
    if hidden_frames > 0 {
        signals.push(Signal::new(
            "hidden-iframe",
            Group::Content,
            0.3,
            format!("The page embeds {hidden_frames} hidden frame(s)."),
        ));
    }
    if asks && foreign_frames > 0 {
        signals.push(Signal::new(
            "foreign-iframe",
            Group::Content,
            0.15,
            "The page that asks for private details embeds content from another site.",
        ));
    }
    if foreign_scripts.len() >= 4 {
        signals.push(Signal::new(
            "many-external-scripts",
            Group::Content,
            0.08,
            format!(
                "The page loads scripts from {} other sites.",
                foreign_scripts.len()
            ),
        ));
    }
    if OBFUSCATED_JS.is_match(html) {
        signals.push(Signal::new(
            "obfuscated-script",
            Group::Content,
            0.3,
            "The page contains scripts written to hide what they do.",
        ));
    }
    if asks && (CONTEXT_MENU.is_match(html) || JS_REDIRECT.is_match(html)) {
        signals.push(Signal::new(
            "evasive-behaviour",
            Group::Content,
            0.15,
            "The page blocks the right-click menu or redirects with a script.",
        ));
    }
    if summary.has_password && empty_action && summary.forms > 0 && other_form_hosts.is_empty() {
        // A login form that posts to itself is normal; not a signal alone.
    }
    // Links whose visible text shows one site and whose target is another.
    let misleading = ANCHOR.captures_iter(html).any(|c| {
        let a = attrs(c.get(1).map_or("", |m| m.as_str()));
        let shown = text_of(c.get(2).map_or("", |m| m.as_str()));
        let shown_host = shown
            .split_whitespace()
            .find(|w| w.contains('.') && !w.contains('@'))
            .and_then(|w| {
                Url::parse(&format!(
                    "https://{}",
                    w.trim_start_matches("https://")
                        .trim_start_matches("http://")
                ))
                .ok()
            })
            .and_then(|u| registrable_of(&u));
        let target = get(&a, "href")
            .and_then(|h| page.join(h).ok())
            .and_then(|u| registrable_of(&u));
        matches!((shown_host, target), (Some(s), Some(t)) if s != t && s.len() > 4)
    });
    if misleading {
        signals.push(Signal::new(
            "misleading-link",
            Group::Content,
            0.3,
            "A link shows one site name as its text but goes to another.",
        ));
    }
    (summary, signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(html: &str, page: &str) -> Vec<&'static str> {
        let page = Url::parse(page).unwrap();
        let owner = registrable_of(&page)
            .and_then(|r| BrandDb::shipped().owner_of(&r).map(|b| b.name.clone()));
        analyze(html, &page, &BrandDb::shipped(), owner.as_deref())
            .1
            .iter()
            .map(|s| s.rule)
            .collect()
    }

    const KIT: &str = r#"<html><head><title>PayPal - Log in</title></head><body>
        <img src="/img/paypal-logo.png" alt="PayPal">
        <form action="https://collector.example/post.php" method="post">
        <input type="email" name="email"><input type="password" name="pw"></form>
        <iframe src="https://track.example/x" width="0" height="0"></iframe></body></html>"#;

    #[test]
    fn credential_kit_is_found() {
        let rules = run(KIT, "https://paypal-verify.example/login");
        for wanted in [
            "page-claims-brand",
            "form-to-other-site",
            "hidden-iframe",
            "brand-imagery",
        ] {
            assert!(rules.contains(&wanted), "{wanted} missing from {rules:?}");
        }
    }

    #[test]
    fn the_real_site_with_the_same_page_is_not_a_brand_claim() {
        let rules = run(KIT, "https://www.paypal.com/signin");
        assert!(!rules.contains(&"page-claims-brand"), "{rules:?}");
    }

    #[test]
    fn plain_login_form_to_itself_is_quiet() {
        let html = r#"<title>Sign in</title><form action="/session" method="post">
            <input type="password" name="p"></form>"#;
        assert!(run(html, "https://app.example.org/login").is_empty());
    }

    #[test]
    fn misleading_link_text_is_found() {
        let html = r#"<a href="https://evil.example/x">https://www.paypal.com/verify</a>"#;
        assert!(run(html, "https://site.example/").contains(&"misleading-link"));
    }

    #[test]
    fn every_requested_resource_is_logged() {
        let html = r#"<link rel="stylesheet" href="/a.css"><script src="https://cdn.example/x.js"></script>
            <img src="//img.example/p.png"><iframe src="/f"></iframe><form action="https://c.example/p"></form>
            <video><source src="/v.mp4"></video><a href="/not-a-request">x</a>"#;
        let page = Url::parse("https://site.example/").unwrap();
        let (summary, _) = analyze(html, &page, &BrandDb::shipped(), None);
        let kinds: Vec<_> = summary
            .requests
            .iter()
            .map(|r| (r.kind, r.third_party))
            .collect();
        assert_eq!(
            kinds,
            [
                ("stylesheet", false),
                ("script", true),
                ("image", true),
                ("iframe", false),
                ("form-submit", true),
                ("media", false)
            ]
        );
    }

    #[test]
    fn hostile_input_is_bounded() {
        let big = "<a ".repeat(200_000);
        let _ = run(&big, "https://site.example/");
    }
}
