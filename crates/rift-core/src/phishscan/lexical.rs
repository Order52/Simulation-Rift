//! Address-only detection: no DNS, no network. Every rule here works from the
//! text of the URL and the brand registry, so it holds when the site is
//! brand new, offline, or not in any feed.
//!
//! Ownership is decided by the registrable domain (Public Suffix List), not
//! by searching the string: `login.microsoftonline.com` belongs to Microsoft;
//! `microsoft-login.example` and `microsoft.com.evil.example` do not.

use unicode_security::{MixedScript, skeleton};

use super::brands::{Brand, BrandDb};
use super::domain::{self, Domain};
use super::score::{Group, Signal};
use super::similarity::{damerau_levenshtein, deconfuse, jaro_winkler};
use crate::text::escape_for_display;
use crate::urlcanon::canonicalize;

/// Words fake sign-in, payment and delivery pages put in their addresses.
const LURES: &[&str] = &[
    "login",
    "logon",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "accounts",
    "secure",
    "security",
    "update",
    "wallet",
    "support",
    "billing",
    "payment",
    "payments",
    "password",
    "recover",
    "recovery",
    "unlock",
    "confirm",
    "auth",
    "authenticate",
    "webscr",
    "banking",
    "invoice",
    "refund",
    "delivery",
    "parcel",
    "tracking",
    "suspended",
    "locked",
    "alert",
    "claim",
    "reward",
    "airdrop",
    "kyc",
    "validate",
    "restore",
    "helpdesk",
    "renew",
    "checkpoint",
    "id",
    "service",
    "customer",
    "limited",
    "resolve",
    "reactivate",
];

/// Extensions free or cheap to register in bulk that phishing leans on, plus
/// the two that read as file names.
const RISKY_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "icu", "cyou",
    "buzz", "rest", "monster", "sbs", "cfd", "work", "support", "link", "live", "bar",
];

const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rb.gy",
    "t.ly",
    "bl.ink",
    "s.id",
    "v.gd",
];

/// Names one edit from a brand that are real words or companies.
const NOT_TYPOS: &[&str] = &["paypay", "finance", "apply"];

/// Query parameters that carry a destination.
const REDIRECT_KEYS: &[&str] = &[
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "continue",
    "return",
    "returnurl",
    "goto",
    "dest",
    "destination",
    "target",
    "link",
    "u",
];

/// The brand an address names or is, and whether it is the brand's own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BrandMatch {
    pub brand: String,
    /// The registrable domain is one of the brand's own.
    pub official: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Lexical {
    pub host: String,
    pub scheme: String,
    pub domain: Option<Domain>,
    pub brand: Option<BrandMatch>,
    pub signals: Vec<Signal>,
    /// The address could not be parsed.
    pub error: Option<String>,
}

fn sig(rule: &'static str, group: Group, weight: f64, text: impl Into<String>) -> Signal {
    Signal::new(rule, group, weight, text)
}

/// Analyses `raw` against `brands`.
pub fn analyze(raw: &str, brands: &BrandDb) -> Lexical {
    let url = match canonicalize(raw.as_bytes()) {
        Ok(url) => url,
        Err(error) => {
            return Lexical {
                error: Some(error.to_string()),
                ..Lexical::default()
            };
        }
    };
    let host = url.host().to_owned();
    if !url.host_is_ip()
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Lexical {
            error: Some("the site name has characters that are not allowed".into()),
            ..Lexical::default()
        };
    }
    let mut out = Lexical {
        host: host.clone(),
        scheme: url.scheme().to_owned(),
        ..Lexical::default()
    };
    let authority = authority(raw);
    obfuscation(raw, authority, &host, url.host_is_ip(), &mut out.signals);
    if url.host_is_ip() {
        out.signals.push(sig(
            "ip-host",
            Group::Structure,
            0.4,
            "The address is a numeric IP address instead of a site name.",
        ));
        port_and_scheme(raw, authority, url.scheme(), &mut out.signals);
        return out;
    }
    let Some(domain) = domain::split(&host) else {
        out.signals.push(sig(
            "unknown-suffix",
            Group::Structure,
            0.1,
            "The site name has no recognised public suffix, so its owner cannot be identified.",
        ));
        return out;
    };

    if let Some(owner) = brands.owner_of_domain(&domain) {
        // The brand's own domain: brand and lure rules do not apply.
        out.brand = Some(BrandMatch {
            brand: owner.name.clone(),
            official: true,
        });
        port_and_scheme(raw, authority, url.scheme(), &mut out.signals);
        out.domain = Some(domain);
        return out;
    }

    let (unicode, ok) = idna::domain_to_unicode(&host);
    let unicode = if ok.is_ok() { unicode } else { host.clone() };
    let hits = brand_hits(brands, &domain, &unicode, url.path());
    if let Some(best) = hits.iter().max_by(|a, b| a.weight.total_cmp(&b.weight)) {
        out.brand = Some(BrandMatch {
            brand: best.brand.name.clone(),
            official: false,
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut hits = hits;
    hits.sort_by(|a, b| b.weight.total_cmp(&a.weight));
    for hit in hits {
        if seen.insert(hit.rule) {
            out.signals
                .push(sig(hit.rule, Group::Brand, hit.weight, hit.text));
        }
    }

    let lures = lures_in(&host, &domain, url.path(), url.query());
    for lure in lures.iter().take(3) {
        out.signals.push(sig(
            "lure-keyword",
            Group::Lure,
            0.12,
            format!(
                "The address uses \u{201c}{}\u{201d}, a word sign-in and payment scams lean on.",
                escape_for_display(lure)
            ),
        ));
    }

    structure(raw, &host, &domain, url.query(), &mut out.signals);
    port_and_scheme(raw, authority, url.scheme(), &mut out.signals);
    out.domain = Some(domain);
    out
}

struct Hit<'a> {
    rule: &'static str,
    weight: f64,
    brand: &'a Brand,
    text: String,
}

/// Every way the address names a brand it does not own.
fn brand_hits<'a>(
    brands: &'a BrandDb,
    domain: &Domain,
    unicode_host: &str,
    path: &str,
) -> Vec<Hit<'a>> {
    let mut hits = Vec::new();
    let name_tokens: Vec<&str> = domain.name.split('-').filter(|t| !t.is_empty()).collect();
    let sub_tokens: Vec<&str> = domain
        .subdomain
        .iter()
        .flat_map(|l| l.split('-'))
        .filter(|t| !t.is_empty())
        .collect();
    let lure_near = name_tokens
        .iter()
        .chain(sub_tokens.iter())
        .any(|t| LURES.contains(t));
    let path_l = percent_encoding::percent_decode_str(path)
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    let path_words: Vec<&str> = path_l.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let lure_in_path = path_words.iter().any(|w| LURES.contains(w));

    for brand in brands.brands() {
        let brand_name = escape_for_display(&brand.name);
        for token in brand.tokens.iter().filter(|t| t.len() >= 3) {
            let short = token.len() < 4;
            // 1. The brand (or its domain) inside a subdomain. (Three-letter names
            //    count only as a whole word next to a lure: `dhl-tracking`.)
            if short
                && !(lure_near
                    && name_tokens
                        .iter()
                        .chain(sub_tokens.iter())
                        .any(|w| w == token))
            {
                continue;
            }
            let official_in_sub = brand
                .domains
                .iter()
                .any(|d| format!(".{}.", domain.subdomain.join(".")).contains(&format!(".{d}.")));
            if official_in_sub {
                hits.push(Hit {
                    rule: "official-domain-in-subdomain",
                    weight: 0.75,
                    brand,
                    text: format!(
                        "The real {brand_name} address appears at the front of the site name, but the site is {}.",
                        escape_for_display(&domain.registrable)
                    ),
                });
            } else if sub_tokens.iter().any(|t| t == token) {
                hits.push(Hit {
                    rule: "brand-in-subdomain",
                    weight: 0.55,
                    brand,
                    text: format!(
                        "The name {brand_name} is used as a subdomain of {}, which is not {brand_name}'s.",
                        escape_for_display(&domain.registrable)
                    ),
                });
            }

            // 2. The brand as a word of the owner's own name.
            for word in &name_tokens {
                let rest = word
                    .strip_prefix(token.as_str())
                    .or_else(|| word.strip_suffix(token.as_str()));
                let joined_to_lure = rest.is_some_and(|r| {
                    LURES.contains(&r) || (!r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                });
                if word == token || joined_to_lure {
                    let with_lure = lure_near || joined_to_lure;
                    hits.push(Hit {
                        rule: if with_lure {
                            "brand-with-lure-in-domain"
                        } else {
                            "brand-in-domain"
                        },
                        weight: if with_lure { 0.62 } else { 0.3 },
                        brand,
                        text: if with_lure {
                            format!(
                                "The site name uses {brand_name} next to a sign-in or payment word, as fake pages do, but the site is {}, not {brand_name}.",
                                escape_for_display(&domain.registrable)
                            )
                        } else {
                            format!(
                                "The site name uses {brand_name}, but the site is {}, not {brand_name}.",
                                escape_for_display(&domain.registrable)
                            )
                        },
                    });
                    continue;
                }
                // 3. A near-miss spelling of the brand.
                if let Some((rule, weight, how)) = typo(word, token) {
                    hits.push(Hit {
                        rule,
                        weight: if lure_near { weight + 0.08 } else { weight },
                        brand,
                        text: format!(
                            "\u{201c}{}\u{201d} is {how} \u{201c}{}\u{201d} ({brand_name}), but the site is {}.",
                            escape_for_display(word),
                            escape_for_display(token),
                            escape_for_display(&domain.registrable)
                        ),
                    });
                }
            }

            // 4. The brand's `.com` written into the name (`paypal-com.example`).
            let names_tld = name_tokens.windows(2).any(|w| {
                w.first() == Some(&token.as_str())
                    && matches!(w.get(1), Some(&("com" | "net" | "org")))
            });
            if names_tld {
                hits.push(Hit {
                    rule: "brand-extension-in-name",
                    weight: 0.35,
                    brand,
                    text: format!(
                        "The site name spells out {brand_name} and an extension (like \u{201c}-com\u{201d}) to look like the real address, but the site is {}.",
                        escape_for_display(&domain.registrable)
                    ),
                });
            }
        }

        // 5a. The brand's name in the path beside a lure (`/paypal/login`).
        if (lure_near || lure_in_path)
            && brand
                .tokens
                .iter()
                .any(|t| t.len() >= 4 && path_words.contains(&t.as_str()))
        {
            hits.push(Hit {
                rule: "brand-in-path",
                weight: 0.35,
                brand,
                text: format!(
                    "The address names {brand_name} in its path beside a sign-in or payment word, but the site is {}.",
                    escape_for_display(&domain.registrable)
                ),
            });
        }
        // 5. The real domain used as a path folder (`/paypal.com/signin`).
        for official in &brand.domains {
            if path_l.match_indices(official.as_str()).any(|(at, _)| {
                let before = path_l.get(..at).and_then(|p| p.chars().last());
                let after = path_l
                    .get(at.saturating_add(official.len())..)
                    .and_then(|p| p.chars().next());
                matches!(before, Some('/' | '.')) && matches!(after, None | Some('/'))
            }) {
                hits.push(Hit {
                    rule: "official-domain-in-path",
                    weight: 0.3,
                    brand,
                    text: format!(
                        "The address has {} after the site name, a trick of fake pages.",
                        escape_for_display(official)
                    ),
                });
            }
        }
    }
    hits.extend(homograph_hits(brands, unicode_host));
    hits
}

/// A near-miss spelling of `token`: (rule, weight, how it differs).
fn typo(word: &str, token: &str) -> Option<(&'static str, f64, &'static str)> {
    if word == token || word.len() < 4 || NOT_TYPOS.contains(&word) {
        return None;
    }
    // Digits and symbols standing in for letters, or `rn` for `m`.
    if word.is_ascii() && deconfuse(word) == token {
        return Some(("brand-lookalike", 0.7, "a look-alike spelling of"));
    }
    if token.len() < 5 {
        return None;
    }
    let distance = damerau_levenshtein(word, token);
    let similar = jaro_winkler(word, token);
    if distance == 1 && similar >= 0.9 && token.len() >= 6 {
        return Some(("brand-typo", 0.5, "one keystroke away from"));
    }
    if distance == 2 && similar >= 0.93 && token.len() >= 9 {
        return Some(("brand-typo", 0.4, "two keystrokes away from"));
    }
    None
}

/// Brand names spelled with characters from other alphabets.
fn homograph_hits<'a>(brands: &'a BrandDb, unicode_host: &str) -> Vec<Hit<'a>> {
    let mut hits = Vec::new();
    for label in unicode_host.split('.') {
        if label.is_ascii() {
            continue;
        }
        let folded: String = skeleton(&label.to_lowercase())
            .collect::<String>()
            .to_lowercase();
        let folded = deconfuse_ascii_pairs(&folded);
        for brand in brands.brands() {
            for token in brand.tokens.iter().filter(|t| t.len() >= 4) {
                if folded
                    .split('-')
                    .any(|w| w == token || deconfuse(w) == *token)
                    || (folded.contains(token.as_str()) && !label.is_single_script())
                {
                    hits.push(Hit {
                        rule: "homograph",
                        weight: 0.85,
                        brand,
                        text: format!(
                            "The site name \u{201c}{}\u{201d} uses characters from other alphabets to look like {}.",
                            escape_for_display(label),
                            escape_for_display(&brand.name)
                        ),
                    });
                }
            }
        }
    }
    hits
}

fn deconfuse_ascii_pairs(s: &str) -> String {
    s.replace("rn", "m").replace("vv", "w")
}

/// Obfuscation of the host: encoding, odd characters, number-form IPs.
fn obfuscation(raw: &str, authority: &str, host: &str, is_ip: bool, out: &mut Vec<Signal>) {
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    if authority.contains('@') {
        let userinfo = authority.rsplit_once('@').map_or("", |(u, _)| u);
        let looks_like_site = userinfo.contains('.') && !userinfo.contains(' ');
        out.push(sig(
            "userinfo-in-url",
            Group::Obfuscation,
            if looks_like_site { 0.75 } else { 0.4 },
            if looks_like_site {
                "The address puts something that looks like a site name before an @; the part after the @ is the real site."
            } else {
                "The address puts a user name before the site name, which can hide the real site."
            },
        ));
    }
    if host_part.contains('%') {
        out.push(sig(
            "encoded-host",
            Group::Obfuscation,
            0.35,
            "The site name contains percent-encoded characters, which hide what it is.",
        ));
    }
    if authority.contains('\\') {
        out.push(sig(
            "backslash-in-authority",
            Group::Obfuscation,
            0.3,
            "The address uses a backslash where the site name ends; browsers and tools disagree on what it means.",
        ));
    }
    if is_ip && !host_part.split(':').next().unwrap_or("").eq(host) {
        out.push(sig(
            "ip-number-form",
            Group::Obfuscation,
            0.4,
            "The numeric address is written in a disguised form (hex, octal or one big number).",
        ));
    }
    let hidden_letters = raw
        .split('%')
        .skip(1)
        .filter(|r| {
            r.get(..2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .is_some_and(|b| b.is_ascii_alphanumeric())
        })
        .count();
    if hidden_letters >= 1 {
        out.push(sig(
            "encoded-letters",
            Group::Obfuscation,
            0.2,
            "Ordinary letters in the address are written as %-codes, a way to hide words from filters.",
        ));
    }
    if raw.contains("%25") {
        out.push(sig(
            "double-encoding",
            Group::Obfuscation,
            0.25,
            "The address is encoded twice (%25), a way to slip past filters.",
        ));
    }
    if host.split('.').any(|l| l.starts_with("xn--")) {
        out.push(sig(
            "punycode",
            Group::Obfuscation,
            0.12,
            "The site name is an internationalised (Punycode) name; what you see may differ from what it is.",
        ));
    }
    if !is_ip {
        let (unicode, ok) = idna::domain_to_unicode(host);
        if ok.is_ok() {
            for label in unicode.split('.') {
                if !label.is_ascii() && !label.is_single_script() {
                    out.push(sig(
                        "mixed-script",
                        Group::Obfuscation,
                        0.6,
                        format!(
                            "Part of the site name (\u{201c}{}\u{201d}) mixes alphabets, a common way to imitate another name.",
                            escape_for_display(label)
                        ),
                    ));
                }
            }
        }
    }
}

fn structure(raw: &str, host: &str, domain: &Domain, query: Option<&str>, out: &mut Vec<Signal>) {
    if domain.subdomain.len() > 3 {
        out.push(sig(
            "deep-subdomain",
            Group::Structure,
            0.15,
            format!(
                "The site name has {} levels of subdomains.",
                domain.subdomain.len()
            ),
        ));
    }
    let hyphens = domain.name.matches('-').count();
    if hyphens >= 3 {
        out.push(sig(
            "many-hyphens",
            Group::Structure,
            0.12,
            "The site name is made of many hyphenated words, as generated fake sites are.",
        ));
    }
    if raw.len() > 250 {
        out.push(sig(
            "long-url",
            Group::Structure,
            0.15,
            format!("The address is very long ({} characters).", raw.len()),
        ));
    } else if raw.len() > 100 {
        out.push(sig(
            "long-url",
            Group::Structure,
            0.06,
            format!("The address is long ({} characters).", raw.len()),
        ));
    }
    if RISKY_TLDS.contains(&domain.suffix.as_str()) {
        out.push(sig(
            "risky-extension",
            Group::Structure,
            0.12,
            format!(
                "The extension .{} is cheap to register in bulk and common in scam sites.",
                escape_for_display(&domain.suffix)
            ),
        ));
    }
    if domain.shared_hosting {
        out.push(sig(
            "shared-hosting",
            Group::Infrastructure,
            0.12,
            format!(
                "This site is on {}, where anyone can publish a site in minutes.",
                escape_for_display(&domain.suffix)
            ),
        ));
    }
    if SHORTENERS.contains(&domain.registrable.as_str()) {
        out.push(sig(
            "url-shortener",
            Group::Structure,
            0.15,
            "This is a link shortener: the destination is unknown until the link is followed.",
        ));
    }
    if let Some(target) = redirect_target(query, &domain.registrable) {
        out.push(sig(
            "redirect-parameter",
            Group::Structure,
            0.25,
            format!(
                "The address carries a redirect to another site ({}).",
                escape_for_display(&target)
            ),
        ));
    }
    let _ = host;
}

/// The other site a query parameter sends the visitor to.
fn redirect_target(query: Option<&str>, own: &str) -> Option<String> {
    for pair in query?.split('&') {
        let (key, value) = pair.split_once('=')?;
        if !REDIRECT_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            continue;
        }
        let decoded = percent_encoding::percent_decode_str(value).decode_utf8_lossy();
        let rest = decoded
            .strip_prefix("https://")
            .or_else(|| decoded.strip_prefix("http://"))
            .or_else(|| decoded.strip_prefix("//"))?;
        let target_host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
        let target = domain::split(&target_host.to_ascii_lowercase())?;
        if target.registrable != own {
            return Some(target.registrable);
        }
    }
    None
}

fn port_and_scheme(raw: &str, authority: &str, scheme: &str, out: &mut Vec<Signal>) {
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let port = if host_port.starts_with('[') {
        host_port
            .rsplit_once("]:")
            .and_then(|(_, p)| p.parse::<u16>().ok())
    } else {
        host_port
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
    };
    if let Some(port) = port
        && !matches!((scheme, port), ("https", 443) | ("http", 80))
    {
        out.push(sig(
            "unusual-port",
            Group::Structure,
            0.2,
            format!("The address uses the unusual port {port}."),
        ));
    }
    if scheme == "http" {
        out.push(sig(
            "no-tls",
            Group::Structure,
            0.08,
            "The connection is not encrypted (http).",
        ));
    }
    let _ = raw;
}

/// Lure words in the site name (outside the owner's own brand words), path
/// and query.
fn lures_in(host: &str, domain: &Domain, path: &str, query: Option<&str>) -> Vec<String> {
    let _ = host;
    let path = path.to_ascii_lowercase();
    let query = query.unwrap_or_default().to_ascii_lowercase();
    let mut found = Vec::new();
    let words = domain
        .name
        .split('-')
        .chain(domain.subdomain.iter().flat_map(|l| l.split('-')))
        .chain(path.split(|c: char| !c.is_ascii_alphanumeric()))
        .chain(query.split(|c: char| !c.is_ascii_alphanumeric()));
    for word in words {
        if LURES.contains(&word) && !found.iter().any(|f| f == word) {
            found.push(word.to_owned());
        }
    }
    found
}

/// The raw authority: between "://" and the first '/', '?' or '#'.
fn authority(raw: &str) -> &str {
    let start = raw.find("://").map_or(0, |at| at.saturating_add(3));
    let rest = raw.get(start..).unwrap_or_default();
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest.get(..end).unwrap_or_default()
}
