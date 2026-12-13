//! The brand registry: who the brands are and which domains are really theirs.
//!
//! The registry is data (`data/brand_registry.txt`), so adding a brand is one
//! line. A brand's own domains are exact registrable domains from the Public
//! Suffix List: `login.microsoftonline.com` is Microsoft's because
//! `microsoftonline.com` is listed, and `microsoft-login.example` is not
//! because nothing says so.

use super::domain;

/// The shipped registry.
pub const SHIPPED: &str = include_str!("../../data/brand_registry.txt");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand {
    pub name: String,
    /// Words imitators use for this brand (lowercase, 4+ letters).
    pub tokens: Vec<String>,
    /// Registrable domains the brand owns.
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BrandDb {
    brands: Vec<Brand>,
}

impl BrandDb {
    /// The shipped registry.
    pub fn shipped() -> Self {
        Self::parse(SHIPPED)
    }

    /// Reads `Name | token,token | domain,domain` lines; `#` starts a comment.
    /// A malformed line is skipped, never guessed at.
    pub fn parse(text: &str) -> Self {
        let mut db = Self::default();
        db.extend(text);
        db
    }

    /// Adds the brands in `text` (same format), after the ones already known.
    pub fn extend(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut parts = line.split('|').map(str::trim);
            let (Some(name), Some(tokens), Some(domains), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let list = |s: &str| -> Vec<String> {
                s.split(',')
                    .map(|w| w.trim().to_ascii_lowercase())
                    .filter(|w| !w.is_empty())
                    .collect()
            };
            let (tokens, domains) = (list(tokens), list(domains));
            let valid = !name.is_empty()
                && !domains.is_empty()
                && tokens.iter().all(|t| t.len() >= 2 && t.is_ascii())
                && domains.iter().all(|d| {
                    domain::split(d).map_or_else(
                        // A domain that is itself a public suffix (googleapis.com).
                        || psl::suffix_str(d) == Some(d.as_str()),
                        |s| s.registrable == *d,
                    )
                });
            if valid {
                self.brands.push(Brand {
                    name: name.to_owned(),
                    tokens,
                    domains,
                });
            }
        }
    }

    pub fn brands(&self) -> &[Brand] {
        &self.brands
    }

    /// The brand that owns `domain`: its registrable domain, or its suffix
    /// when the brand's own domain is itself a public suffix.
    pub fn owner_of_domain(&self, domain: &domain::Domain) -> Option<&Brand> {
        self.owner_of(&domain.registrable)
            .or_else(|| self.owner_of(&domain.suffix))
    }

    /// The brand that owns `registrable`, if any.
    pub fn owner_of(&self, registrable: &str) -> Option<&Brand> {
        self.brands
            .iter()
            .find(|b| b.domains.iter().any(|d| d == registrable))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_registry_parses_every_line() {
        let lines = SHIPPED
            .lines()
            .filter(|l| !l.split('#').next().unwrap_or_default().trim().is_empty())
            .count();
        assert_eq!(BrandDb::shipped().brands().len(), lines);
    }

    #[test]
    fn ownership_is_exact_registrable_domain() {
        let db = BrandDb::shipped();
        assert_eq!(
            db.owner_of("microsoftonline.com").unwrap().name,
            "Microsoft"
        );
        assert!(db.owner_of("microsoft-login.example").is_none());
    }

    #[test]
    fn extend_adds_a_brand_and_skips_bad_lines() {
        let mut db = BrandDb::default();
        db.extend("Acme | acmebank | acmebank.example\nbroken line\nNo Domains | x |\n");
        assert_eq!(db.brands().len(), 1);
    }
}
