//! Explainable risk scoring, 0 to 100.
//!
//! Every detector emits [`Signal`]s: a rule id, a group, a weight (0 to 1,
//! roughly "how much this alone suggests phishing") and a sentence. Signals
//! in one group measure the same thing from different angles, so inside a
//! group the strongest counts in full and the others add only a fraction of
//! what is left (no double counting). Groups are independent evidence, and
//! combine as a noisy-OR: `1 - prod(1 - group)`. A confirmed threat-feed
//! listing is a fact, not a hint, and sets a floor.
//!
//! The weights are starting points, not truths. The thresholds are
//! calibrated against labelled data (`tests/phish_eval.rs`).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// The address imitates a brand it does not own.
    Brand,
    /// Words fake sign-in and payment pages use.
    Lure,
    /// The shape of the address.
    Structure,
    /// Encoding and characters that hide what the address is.
    Obfuscation,
    /// Registration age, DNS, hosting, certificate.
    Infrastructure,
    /// What the page itself does.
    Content,
    /// Threat-intelligence listings.
    Intel,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Signal {
    pub rule: &'static str,
    pub group: Group,
    pub weight: f64,
    pub explanation: String,
    /// A confirmed listing in a threat feed: sets a score floor.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
}

impl Signal {
    pub fn new(
        rule: &'static str,
        group: Group,
        weight: f64,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            rule,
            group,
            weight: weight.clamp(0.0, 1.0),
            explanation: explanation.into(),
            confirmed: false,
        }
    }

    pub fn confirmed(mut self) -> Self {
        self.confirmed = true;
        self
    }
}

/// What each further signal in a group adds, as a share of the room left.
const WITHIN_GROUP_SHARE: f64 = 0.3;
/// The score a confirmed listing is at least.
const CONFIRMED_FLOOR: f64 = 0.92;

/// The probability-like score of one group: strongest first, the rest
/// discounted.
fn group_value(weights: &mut [f64]) -> f64 {
    weights.sort_by(|a, b| b.total_cmp(a));
    let mut rest = weights.iter();
    let Some(first) = rest.next() else {
        return 0.0;
    };
    rest.fold(*first, |p, w| p + WITHIN_GROUP_SHARE * w * (1.0 - p))
}

/// Combines signals into 0..=100.
pub fn combine(signals: &[Signal]) -> u8 {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<Group, Vec<f64>> = BTreeMap::new();
    for s in signals {
        groups.entry(s.group).or_default().push(s.weight);
    }
    let clear = groups
        .values_mut()
        .map(|w| 1.0 - group_value(w))
        .product::<f64>();
    let mut p = 1.0 - clear;
    if signals.iter().any(|s| s.confirmed) {
        p = p.max(CONFIRMED_FLOOR);
    }
    // p is within 0..=1, so the cast is exact after rounding.
    (p.clamp(0.0, 1.0) * 100.0).round() as u8
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    LowRisk,
    Suspicious,
    HighRisk,
    LikelyMalicious,
}

impl Classification {
    pub fn label(self) -> &'static str {
        match self {
            Self::LowRisk => "low risk",
            Self::Suspicious => "suspicious",
            Self::HighRisk => "high risk",
            Self::LikelyMalicious => "likely malicious",
        }
    }
}

/// Lower bounds of the bands above "low risk". The defaults are the
/// suggested 20/40/70; `tests/phish_eval.rs` checks them against data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub suspicious: u8,
    pub high: u8,
    pub malicious: u8,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            suspicious: 20,
            high: 40,
            malicious: 70,
        }
    }
}

impl Thresholds {
    pub fn classify(&self, score: u8) -> Classification {
        if score >= self.malicious {
            Classification::LikelyMalicious
        } else if score >= self.high {
            Classification::HighRisk
        } else if score >= self.suspicious {
            Classification::Suspicious
        } else {
            Classification::LowRisk
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// How far to trust the classification. It is about the evidence, not the
/// score: a low score from a lexical check alone is `Low` (nothing was
/// found, but little was looked at), never "verified safe".
///
/// - confirmed listing, or 3+ independent groups firing: High
/// - 2 groups firing, or a clean result where most checks ran: Medium
/// - otherwise Low
pub fn confidence(signals: &[Signal], completed: usize, requested: usize) -> Confidence {
    let groups: std::collections::BTreeSet<Group> = signals
        .iter()
        .filter(|s| s.weight >= 0.1)
        .map(|s| s.group)
        .collect();
    if signals.iter().any(|s| s.confirmed) || groups.len() >= 3 {
        Confidence::High
    } else if groups.len() == 2
        || (groups.is_empty()
            && completed.saturating_mul(4) >= requested.saturating_mul(3)
            && completed >= 3)
    {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(group: Group, w: f64) -> Signal {
        Signal::new("t", group, w, "t")
    }

    #[test]
    fn nothing_scores_zero() {
        assert_eq!(combine(&[]), 0);
    }

    #[test]
    fn one_group_is_not_double_counted() {
        let one = combine(&[s(Group::Brand, 0.6)]);
        let two = combine(&[s(Group::Brand, 0.6), s(Group::Brand, 0.6)]);
        assert_eq!(one, 60);
        assert!(two > one && two < 80, "{two}");
    }

    #[test]
    fn independent_groups_add_up() {
        let both = combine(&[s(Group::Brand, 0.5), s(Group::Content, 0.5)]);
        assert_eq!(both, 75);
    }

    #[test]
    fn confirmed_listing_is_a_floor() {
        let listed = Signal::new("feed", Group::Intel, 0.5, "listed").confirmed();
        assert!(combine(&[listed]) >= 92);
    }

    #[test]
    fn bands() {
        let t = Thresholds::default();
        assert_eq!(t.classify(19), Classification::LowRisk);
        assert_eq!(t.classify(20), Classification::Suspicious);
        assert_eq!(t.classify(40), Classification::HighRisk);
        assert_eq!(t.classify(70), Classification::LikelyMalicious);
    }

    #[test]
    fn a_clean_lexical_only_scan_is_low_confidence() {
        assert_eq!(confidence(&[], 1, 1), Confidence::Low);
    }
}
