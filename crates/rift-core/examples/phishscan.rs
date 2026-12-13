//! `cargo run -p rift-core --example phishscan -- [--online] [--json] URL...`
//!
//! Offline by default (address only). `--online` adds DNS, RDAP, redirect
//! tracing, page analysis and any configured threat-intelligence provider
//! (environment: RIFT_URLHAUS_AUTH_KEY, RIFT_PHISHTANK=1, RIFT_OPENPHISH=1,
//! RIFT_VIRUSTOTAL_KEY, RIFT_SAFE_BROWSING_KEY).

use rift_core::phishscan::threatintel::IntelConfig;
use rift_core::phishscan::{Online, Scanner};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let online = args.iter().any(|a| a == "--online");
    let json = args.iter().any(|a| a == "--json");
    let scanner = Scanner::new().with_intel(IntelConfig::from_env());
    for url in args.iter().filter(|a| !a.starts_with("--")) {
        let report = scanner.scan(
            url,
            if online {
                Online::all()
            } else {
                Online::none()
            },
        );
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        } else {
            println!(
                "{} [{} / confidence {:?}] {}",
                report.score,
                report.classification.label(),
                report.confidence,
                url
            );
            for line in &report.explanations {
                println!("  - {line}");
            }
            if online {
                println!("  Request log ({} entries):", report.request_log.len());
                for r in &report.request_log {
                    let who = if r.third_party {
                        "third-party"
                    } else {
                        "first-party"
                    };
                    let status = r.status.map_or(String::new(), |s| format!(" -> {s}"));
                    println!("    {:<12} {who:<11} {}{status}", r.kind, r.url);
                }
            }
        }
    }
}
