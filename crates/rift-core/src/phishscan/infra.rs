//! Domain and infrastructure checks: DNS, registration age (RDAP) and the
//! TLS state seen while fetching. These are supporting signals: a young
//! domain, a private address or a shared host does not prove phishing, and a
//! valid certificate does not prove legitimacy (anyone can get one).

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Duration;

use super::score::{Group, Signal};
use super::threatintel::{Http, HttpRequest};

/// What a DNS lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns {
    Resolved(Vec<IpAddr>),
    /// The name does not exist (or has no address).
    NotFound,
    /// The lookup timed out or failed for another reason.
    Failed(String),
}

/// Resolves `host` with a deadline (the system resolver has none of its own).
pub fn resolve(host: &str, timeout: Duration) -> Dns {
    let target = format!("{host}:443");
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(
            target
                .to_socket_addrs()
                .map(|i| i.map(|a| a.ip()).collect::<Vec<_>>()),
        );
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) if !ips.is_empty() => Dns::Resolved(ips),
        Ok(Ok(_)) => Dns::NotFound,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Dns::NotFound,
        // `getaddrinfo` reports an unknown name as a generic "failed to lookup".
        Ok(Err(e))
            if e.to_string().contains("lookup address")
                || e.to_string().contains("not known")
                || e.to_string().contains("No address") =>
        {
            Dns::NotFound
        }
        Ok(Err(_)) => Dns::Failed("lookup failed".into()),
        Err(_) => Dns::Failed("timed out".into()),
    }
}

/// Whether an address is one a public site would never be served from.
pub fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
                || o[0] == 0
                || o[0] >= 224
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || v6.to_ipv4_mapped().is_some_and(|v4| is_non_public(IpAddr::V4(v4)))
        }
    }
}

/// Signals from a DNS result.
pub fn dns_signals(dns: &Dns) -> Vec<Signal> {
    match dns {
        Dns::Resolved(ips) if ips.iter().any(|ip| is_non_public(*ip)) => vec![Signal::new(
            "resolves-to-private-address",
            Group::Infrastructure,
            0.3,
            "The site name points at a private or local address, which a public site never does.",
        )],
        _ => Vec::new(),
    }
}

/// Days since registration, from the RDAP "registration" event.
pub fn registration_age_days(rdap_json: &[u8], now_unix: i64) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_slice(rdap_json).ok()?;
    let when = v
        .get("events")?
        .as_array()?
        .iter()
        .find(|e| e.get("eventAction").and_then(|a| a.as_str()) == Some("registration"))?
        .get("eventDate")?
        .as_str()?;
    let registered = parse_rfc3339(when)?;
    Some(now_unix.saturating_sub(registered) / 86_400)
}

/// Inputs are bounded (year 1..=9999, 2-digit fields), so the i64 date
/// arithmetic cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
/// RFC 3339 `YYYY-MM-DDTHH:MM:SS...` to Unix seconds (UTC; an offset is applied).
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, time) = text.split_once(['T', 't'])?;
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let hms: String = time.chars().take(8).collect();
    let mut t = hms.split(':');
    let (h, mi, s): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    if !(1..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&day)
        || !(0..=24).contains(&h)
        || !(0..=59).contains(&mi)
        || !(0..=60).contains(&s)
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut secs = days * 86_400 + h * 3600 + mi * 60 + s;
    let zone = time.get(8..).unwrap_or_default();
    let zone = zone.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(sign) = zone.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let mut z = zone.get(1..)?.split(':');
        let off: i64 = z.next()?.parse::<i64>().ok()? * 3600
            + z.next().unwrap_or("0").parse::<i64>().ok()? * 60;
        secs -= if sign == '+' { off } else { -off };
    }
    Some(secs)
}

pub fn age_signal(days: i64) -> Option<Signal> {
    let weight = match days {
        i64::MIN..=6 => 0.45,
        7..=29 => 0.3,
        30..=89 => 0.12,
        _ => return None,
    };
    Some(Signal::new(
        "recently-registered",
        Group::Infrastructure,
        weight,
        format!(
            "The domain was registered {days} day(s) ago; new domains are common in phishing (and in legitimate new sites)."
        ),
    ))
}

/// Registration age for a registrable domain, through the RDAP bootstrap
/// service (which redirects to the right registry). Err is a short reason.
pub fn rdap_age_days(
    http: &dyn Http,
    registrable: &str,
    timeout: Duration,
    now_unix: i64,
) -> Result<Option<i64>, String> {
    let request = HttpRequest {
        method: "GET",
        url: format!("https://rdap.org/domain/{registrable}"),
        headers: vec![
            ("Accept", "application/rdap+json".into()),
            ("User-Agent", "phishscan/1.0".into()),
        ],
        body: None,
    };
    let response = http.send(&request, timeout)?;
    match response.status {
        200 => Ok(registration_age_days(&response.body, now_unix)),
        404 => Ok(None),
        429 => Err("rate limited".into()),
        other => Err(format!("http {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::threatintel::HttpResponse;
    use super::*;

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(
            parse_rfc3339("2024-02-29T12:00:00.123Z"),
            Some(1_709_208_000)
        );
        assert_eq!(
            parse_rfc3339("2024-01-01T02:00:00+02:00"),
            Some(1_704_067_200)
        );
        assert_eq!(parse_rfc3339("garbage"), None);
    }

    #[test]
    fn age_from_rdap_events() {
        let body = br#"{"events":[{"eventAction":"last changed","eventDate":"2026-01-01T00:00:00Z"},{"eventAction":"registration","eventDate":"2026-12-01T00:00:00Z"}]}"#;
        let now = parse_rfc3339("2026-12-13T00:00:00Z").unwrap();
        assert_eq!(registration_age_days(body, now), Some(12));
        assert!(age_signal(12).unwrap().weight > age_signal(60).unwrap().weight);
        assert!(age_signal(400).is_none());
    }

    #[test]
    fn non_public_addresses() {
        for ip in [
            "10.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "192.168.0.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_non_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_non_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn rdap_failures_are_reported_not_guessed() {
        struct Down;
        impl Http for Down {
            fn send(&self, _: &HttpRequest, _: Duration) -> Result<HttpResponse, String> {
                Err("timed out".into())
            }
        }
        assert_eq!(
            rdap_age_days(&Down, "x.example", Duration::from_secs(1), 0),
            Err("timed out".into())
        );
    }
}
