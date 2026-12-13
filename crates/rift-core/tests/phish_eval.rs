//! Measures the phishing scanner on labelled URLs, before and after.
//!
//! "Before" is the earlier engine: a URL counts as flagged when
//! `heuristics::assess` returns a Warn flag. "After" is `phishscan` at the
//! "suspicious" threshold. Everything is offline.
//!
//! The datasets are small, synthetic and written by the authors of the
//! detector, so the numbers are an optimistic regression gauge, not a claim
//! about real-world accuracy. Load real feeds with `RIFT_EVAL_CSV=path`
//! (same `label,url` format) to measure on authorised data.
//!
//! Calibration and evaluation sets share no registrable domain
//! (`sets_share_no_domain`); thresholds are picked on calibration only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::time::Instant;

use rift_core::heuristics::{HeuristicConfig, SHIPPED_BRANDS, Severity, assess, parse_brands};
use rift_core::phishscan::Scanner;
use rift_core::phishscan::domain;
use rift_core::urlcanon::canonicalize;

fn load(text: &str) -> Vec<(bool, String)> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_once(','))
        .map(|(label, url)| (label == "phish", url.to_owned()))
        .collect()
}

fn calibration() -> Vec<(bool, String)> {
    load(include_str!("data/calibration.csv"))
}

fn evaluation() -> Vec<(bool, String)> {
    match std::env::var("RIFT_EVAL_CSV") {
        Ok(path) => load(&std::fs::read_to_string(path).unwrap()),
        Err(_) => load(include_str!("data/evaluation.csv")),
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Metrics {
    tp: f64,
    fp: f64,
    tn: f64,
    fn_: f64,
}

impl Metrics {
    fn add(&mut self, truth: bool, flagged: bool) {
        match (truth, flagged) {
            (true, true) => self.tp += 1.0,
            (false, true) => self.fp += 1.0,
            (false, false) => self.tn += 1.0,
            (true, false) => self.fn_ += 1.0,
        }
    }
    fn accuracy(&self) -> f64 {
        (self.tp + self.tn) / (self.tp + self.tn + self.fp + self.fn_)
    }
    fn precision(&self) -> f64 {
        if self.tp + self.fp == 0.0 {
            1.0
        } else {
            self.tp / (self.tp + self.fp)
        }
    }
    fn recall(&self) -> f64 {
        self.tp / (self.tp + self.fn_)
    }
    fn f1(&self) -> f64 {
        2.0 * self.precision() * self.recall() / (self.precision() + self.recall())
    }
    fn fpr(&self) -> f64 {
        self.fp / (self.fp + self.tn)
    }
    fn fnr(&self) -> f64 {
        self.fn_ / (self.fn_ + self.tp)
    }
}

fn old_engine_flags(url: &str) -> bool {
    let config = HeuristicConfig {
        protected_domains: parse_brands(SHIPPED_BRANDS)
            .into_iter()
            .map(|b| b.domain)
            .collect(),
        ..HeuristicConfig::default()
    };
    match canonicalize(url.as_bytes()) {
        Ok(c) => assess(url.as_bytes(), &c, &config)
            .iter()
            .any(|f| f.severity() == Severity::Warn),
        Err(_) => true,
    }
}

fn row(name: &str, m: &Metrics) -> String {
    format!(
        "| {name} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} |",
        m.accuracy(),
        m.precision(),
        m.recall(),
        m.f1(),
        m.fpr(),
        m.fnr()
    )
}

fn run(set: &[(bool, String)], threshold: u8) -> (Metrics, Metrics, Vec<u128>, Vec<String>) {
    let scanner = Scanner::new();
    let (mut old, mut new) = (Metrics::default(), Metrics::default());
    let mut micros = Vec::new();
    let mut errors = Vec::new();
    for (truth, url) in set {
        old.add(*truth, old_engine_flags(url));
        let t = Instant::now();
        let report = scanner.scan_offline(url);
        micros.push(t.elapsed().as_micros());
        let flagged = report.score >= threshold;
        new.add(*truth, flagged);
        if flagged != *truth {
            errors.push(format!(
                "{} {url} (score {})",
                if *truth { "MISSED" } else { "FALSE-POSITIVE" },
                report.score
            ));
        }
    }
    micros.sort_unstable();
    (old, new, micros, errors)
}

#[test]
fn sets_share_no_domain() {
    let reg = |u: &str| {
        let c = canonicalize(u.as_bytes()).unwrap();
        domain::split(c.host()).map_or_else(|| c.host().to_owned(), |d| d.registrable)
    };
    let cal: std::collections::HashSet<String> =
        calibration().iter().map(|(_, u)| reg(u)).collect();
    let shared: Vec<String> = load(include_str!("data/evaluation.csv"))
        .iter()
        .map(|(_, u)| reg(u))
        .filter(|d| cal.contains(d))
        .collect();
    assert!(shared.is_empty(), "domain leakage: {shared:?}");
}

#[test]
fn measured_performance() {
    // Threshold chosen on calibration data only: the lowest cut-off that
    // keeps the false-positive rate at or under 2%, then best F1.
    let cal = calibration();
    let mut best = (20u8, -1.0f64);
    for t in 10..=70u8 {
        let (_, m, _, _) = run(&cal, t);
        if m.fpr() <= 0.02 && m.f1() > best.1 {
            best = (t, m.f1());
        }
    }
    let chosen = best.0;
    let eval = evaluation();
    let (old, new_default, micros, errors_default) = run(&eval, 20);
    let (_, new_cal, _, errors_cal) = run(&eval, chosen);
    let p50 = micros[micros.len() / 2];
    let p95 = micros[micros.len() * 95 / 100];
    println!("\ncalibration-selected threshold: {chosen} (suggested default 20)");
    println!(
        "evaluation set: {} urls ({} phishing)\n",
        eval.len(),
        eval.iter().filter(|(t, _)| *t).count()
    );
    println!("| engine | accuracy | precision | recall | F1 | FPR | FNR |");
    println!("|---|---|---|---|---|---|---|");
    println!("{}", row("before (heuristics warn)", &old));
    println!("{}", row("after, threshold 20", &new_default));
    println!(
        "{}",
        row(&format!("after, threshold {chosen} (calibrated)"), &new_cal)
    );
    println!("\nlatency per URL (offline): p50 {p50} us, p95 {p95} us");
    println!("errors at 20: {errors_default:#?}\nerrors at {chosen}: {errors_cal:#?}");

    // Regression floors, set below the measured values so they catch
    // breakage without pretending to be a guarantee.
    assert!(
        new_default.recall() >= 0.90,
        "recall {}",
        new_default.recall()
    );
    assert!(new_default.fpr() <= 0.05, "fpr {}", new_default.fpr());
    assert!(new_default.recall() > old.recall(), "no better than before");
    assert!(p95 < 5_000, "p95 latency {p95} us");
}
