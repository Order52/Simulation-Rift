#![allow(clippy::unwrap_used)]
//! Lexical detection over synthetic phishing URLs and legitimate controls.
//! Runs with no network: every verdict here comes from the address alone.

use rift_core::heuristics::{
    Flag, HeuristicConfig, SHIPPED_BRANDS, Severity, assess, parse_brands,
};
use rift_core::urlcanon::canonicalize;

const PHISH: &[&str] = &[
    "https://paypal-verify.example/login",
    "https://paypal.com.account-update.example",
    "https://microsoft365-login.example/verify",
    "https://google-security.example/signin",
    "https://appleid-verify.example/login",
    "https://amazon-payment.example/update",
    "https://netflix-billing.example/renew",
    "https://facebook-security.example/checkpoint",
    "https://instagram-verify.example/login",
    "https://binance-wallet.example/verify",
    "https://dhl-tracking.example/payment",
    "https://steamcommunity-login.example",
];

const LEGIT: &[&str] = &[
    "https://www.paypal.com",
    "https://login.microsoftonline.com",
    "https://accounts.google.com",
    "https://account.apple.com",
    "https://www.amazon.com",
    "https://www.netflix.com",
    "https://github.com",
    "https://www.cloudflare.com",
];

fn config() -> HeuristicConfig {
    let mut protected: Vec<String> = parse_brands(SHIPPED_BRANDS)
        .into_iter()
        .map(|b| b.domain)
        .collect();
    protected.push("microsoftonline.com".into());
    HeuristicConfig {
        protected_domains: protected,
        ..HeuristicConfig::default()
    }
}

fn flags(raw: &str) -> Vec<Flag> {
    let url = canonicalize(raw.as_bytes()).unwrap();
    assess(raw.as_bytes(), &url, &config())
}

fn warned(raw: &str) -> bool {
    flags(raw).iter().any(|f| f.severity() == Severity::Warn)
}

#[test]
fn synthetic_phishing_urls_are_warned_without_dns() {
    let missed: Vec<_> = PHISH.iter().filter(|u| !warned(u)).collect();
    assert!(missed.is_empty(), "missed: {missed:#?}");
}

#[test]
fn legitimate_controls_are_quiet() {
    let noisy: Vec<_> = LEGIT.iter().filter(|u| !flags(u).is_empty()).collect();
    assert!(noisy.is_empty(), "flagged: {noisy:#?}");
}
