//! The registrable domain of a host, from the Public Suffix List.
//!
//! `login.example.co.uk` is owned by `example.co.uk`, not by `co.uk` and not
//! by anything a string search finds inside it. Everything that decides who
//! owns an address goes through [`split`].

use psl::Type;

/// A host split by the Public Suffix List.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    /// The owner's name: `example.co.uk`.
    pub registrable: String,
    /// The public suffix: `co.uk`.
    pub suffix: String,
    /// The label that names the owner: `example`.
    pub name: String,
    /// Labels left of the registrable domain, outermost last: `["login"]`.
    pub subdomain: Vec<String>,
    /// The suffix is a private-section entry (`github.io`, `web.app`):
    /// anyone can register a name under it, so the platform is not the owner.
    pub shared_hosting: bool,
}

/// Splits `host` (lowercase, ASCII/punycode, no port). None for an IP
/// address, a bare suffix, or a name the list has no rule for.
pub fn split(host: &str) -> Option<Domain> {
    let host = host.trim_end_matches('.');
    let registrable = psl::domain_str(host)?.to_owned();
    let suffix = psl::suffix_str(host)?.to_owned();
    let shared_hosting = psl::suffix(host.as_bytes())
        .and_then(|s| s.typ())
        .is_some_and(|t| t == Type::Private);
    let name = registrable
        .strip_suffix(suffix.as_str())?
        .trim_end_matches('.')
        .to_owned();
    let subdomain = host
        .strip_suffix(registrable.as_str())
        .unwrap_or_default()
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    Some(Domain {
        registrable,
        suffix,
        name,
        subdomain,
        shared_hosting,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_multi_label_suffixes() {
        let d = split("login.example.co.uk").unwrap();
        assert_eq!(d.registrable, "example.co.uk");
        assert_eq!(d.suffix, "co.uk");
        assert_eq!(d.name, "example");
        assert_eq!(d.subdomain, ["login"]);
        assert!(!d.shared_hosting);
    }

    #[test]
    fn platform_subdomains_are_separate_owners() {
        let d = split("paypal.github.io").unwrap();
        assert_eq!(d.registrable, "paypal.github.io");
        assert!(d.shared_hosting);
    }

    #[test]
    fn a_bare_suffix_has_no_owner() {
        assert!(split("co.uk").is_none());
    }
}
