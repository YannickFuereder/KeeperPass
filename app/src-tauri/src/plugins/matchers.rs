//! Content matchers (SPEC §7.3): find connection targets in non-secret field values.

use std::net::Ipv6Addr;
use std::sync::OnceLock;

use regex::Regex;

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?\b").unwrap()
    })
}

fn hostname_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*(?::\d{1,5})?$").unwrap()
    })
}

/// Splits a value that is a URL into (scheme, authority). Plain values give None.
pub fn url_parts(value: &str) -> Option<(String, String)> {
    let (scheme, rest) = value.trim().split_once("://")?;
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    (!authority.is_empty()).then(|| (scheme.to_ascii_lowercase(), authority.to_string()))
}

/// The port of a target ("host:port", "[v6]:port"), if any.
pub fn port_of(target: &str) -> Option<u16> {
    if let Some(rest) = target.strip_prefix('[') {
        return rest.split_once("]:").and_then(|(_, p)| p.parse().ok());
    }
    if target.matches(':').count() == 1 {
        return target.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
    }
    None
}

/// The host of a target without port or brackets.
pub fn host_of(target: &str) -> String {
    if let Some(rest) = target.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    if target.matches(':').count() == 1 {
        return target.split(':').next().unwrap_or(target).to_string();
    }
    target.to_string()
}

/// Targets in `value` for one pattern. Web URLs (http/https) never yield targets except through
/// `regex`, so a website entry does not offer "Open in Remote Desktop".
pub fn find(pattern: &str, custom: Option<&Regex>, value: &str) -> Vec<String> {
    let value = value.trim();
    if value.is_empty() {
        return Vec::new();
    }
    if pattern == "regex" {
        let Some(re) = custom else { return Vec::new() };
        return re
            .captures_iter(value)
            .filter_map(|c| c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string()))
            .collect();
    }

    let subject = match url_parts(value) {
        Some((scheme, _)) if scheme == "http" || scheme == "https" => return Vec::new(),
        Some((_, authority)) => authority,
        None => value.to_string(),
    };

    match pattern {
        "ipv4" => ipv4_re().find_iter(&subject).map(|m| m.as_str().to_string()).collect(),
        "ipv6" => subject
            .split(|c: char| c.is_whitespace() || ",;()".contains(c))
            .filter_map(|tok| {
                let host = tok.strip_prefix('[').map(|r| r.split(']').next().unwrap_or(r)).unwrap_or(tok);
                (host.matches(':').count() >= 2 && host.parse::<Ipv6Addr>().is_ok()).then(|| tok.to_string())
            })
            .collect(),
        "hostname" | "fqdn" | "host_port" => {
            let whole = subject.trim();
            if !hostname_re().is_match(whole) || whole.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':') {
                // Plain IPs are left to the ipv4 matcher.
                return if pattern == "host_port" && ipv4_re().is_match(whole) && port_of(whole).is_some() {
                    vec![whole.to_string()]
                } else {
                    Vec::new()
                };
            }
            let host = host_of(whole);
            let ok = match pattern {
                "fqdn" => host.contains('.') && host.rsplit('.').next().is_some_and(|tld| tld.chars().all(|c| c.is_ascii_alphabetic())),
                "host_port" => port_of(whole).is_some(),
                _ => true,
            };
            if ok { vec![whole.to_string()] } else { Vec::new() }
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_targets() {
        assert_eq!(find("ipv4", None, "Windows-User [192.168.0.82]"), vec!["192.168.0.82"]);
        assert_eq!(find("ipv4", None, "10.8.86.19:22"), vec!["10.8.86.19:22"]);
        assert_eq!(find("ipv4", None, "rdp://10.0.4.12:3390"), vec!["10.0.4.12:3390"]);
        assert!(find("ipv4", None, "https://10.0.0.1/admin").is_empty());
        assert!(find("ipv4", None, "version 1.2.3").is_empty());
        assert_eq!(find("hostname", None, "server01"), vec!["server01"]);
        assert_eq!(find("fqdn", None, "db.example.org"), vec!["db.example.org"]);
        assert!(find("fqdn", None, "server01").is_empty());
        assert!(find("hostname", None, "not a host").is_empty());
        assert_eq!(find("host_port", None, "git.example.org:22"), vec!["git.example.org:22"]);
        assert_eq!(find("host_port", None, "10.0.0.5:22"), vec!["10.0.0.5:22"]);
        assert_eq!(find("ipv6", None, "fe80::1"), vec!["fe80::1"]);
        let re = Regex::new(r"vm-(\d+)").unwrap();
        assert_eq!(find("regex", Some(&re), "see vm-42"), vec!["42"]);
        assert_eq!(port_of("[fe80::1]:3389"), Some(3389));
        assert_eq!(host_of("[fe80::1]:3389"), "fe80::1");
        assert_eq!(host_of("host:22"), "host");
    }
}
