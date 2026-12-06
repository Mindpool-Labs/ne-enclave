// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Strict parser for `Host:` header values.
//!
//! The proxy takes the upstream destination from the `Host:` header. The
//! credential and supply-chain checks compare that destination against
//! exact hostnames and ports, so the parser accepts one canonical form only:
//! a lowercase hostname, optionally followed by `:port`. Anything else
//! (userinfo, whitespace, wildcards, empty labels, bad ports) is rejected.
//! A cleartext request that omits a port means port 80. A request inside
//! a TLS CONNECT tunnel that omits a port means port 443. A CONNECT target
//! must name its port explicitly.

use std::net::Ipv6Addr;

use thiserror::Error;

/// Port used when a cleartext `Host:` value or allowlist entry omits one.
pub const DEFAULT_PORT: u16 = 80;

/// Port used when a `Host:` value inside a TLS tunnel omits one.
pub const TLS_DEFAULT_PORT: u16 = 443;

/// Why a `Host:` value was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HostError {
    /// The value is empty.
    #[error("host value is empty")]
    Empty,
    /// The value contains whitespace, control characters, or `@`.
    #[error("host value contains a forbidden character")]
    ForbiddenCharacter,
    /// The hostname is not a valid DNS-style name or IP literal.
    #[error("host value is malformed")]
    Malformed,
    /// The port is missing, not numeric, or outside 1..=65535.
    #[error("host port is invalid")]
    InvalidPort,
    /// The value names no port, and the caller requires one.
    #[error("host value has no explicit port")]
    MissingPort,
}

/// Canonical destination named by a `Host:` value or an allowlist entry.
///
/// `host` is lowercase, with brackets kept around IPv6 literals. `port` is
/// the explicit port, or [`DEFAULT_PORT`] when the source named none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// Canonical lowercase hostname or bracketed IPv6 literal.
    pub host: String,
    /// Effective TCP port.
    pub port: u16,
}

/// Parse a `Host:` value into its canonical host and effective port.
/// An omitted port means [`DEFAULT_PORT`].
pub fn authority(raw: &str) -> Result<Authority, HostError> {
    authority_with_default(raw, DEFAULT_PORT)
}

/// Parse a value and use `default_port` when it names no port.
pub fn authority_with_default(raw: &str, default_port: u16) -> Result<Authority, HostError> {
    let (host, port) = split_host_port(raw)?;
    Ok(Authority {
        host,
        port: port.unwrap_or(default_port),
    })
}

/// Parse a CONNECT target. The port must be explicit (RFC 9110 §9.3.6).
pub fn authority_explicit_port(raw: &str) -> Result<Authority, HostError> {
    let (host, port) = split_host_port(raw)?;
    Ok(Authority {
        host,
        port: port.ok_or(HostError::MissingPort)?,
    })
}

/// Split a value into its canonical lowercase host and its explicit port.
///
/// The port is `None` when the value names none. Callers choose the
/// default. Userinfo, whitespace, wildcards, and bad ports are rejected.
pub fn split_host_port(raw: &str) -> Result<(String, Option<u16>), HostError> {
    if raw.is_empty() {
        return Err(HostError::Empty);
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'@')
    {
        return Err(HostError::ForbiddenCharacter);
    }

    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']').ok_or(HostError::Malformed)?;
        let literal = &rest[..close];
        let after = &rest[close + 1..];
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(HostError::Malformed)?),
        };
        let addr: Ipv6Addr = literal.parse().map_err(|_| HostError::Malformed)?;
        (format!("[{addr}]"), port)
    } else {
        match raw.matches(':').count() {
            0 => (raw.to_string(), None),
            1 => {
                let (host, port) = raw.split_once(':').ok_or(HostError::Malformed)?;
                (host.to_string(), Some(port))
            }
            _ => return Err(HostError::Malformed),
        }
    };

    let port = port.map(parse_port).transpose()?;
    if !host.starts_with('[') {
        validate_dns_name(&host)?;
    }
    Ok((host.to_ascii_lowercase(), port))
}

/// Return the lowercase hostname of a `Host:` value, with any port removed.
pub fn hostname(raw: &str) -> Result<String, HostError> {
    authority(raw).map(|a| a.host)
}

fn parse_port(port: &str) -> Result<u16, HostError> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostError::InvalidPort);
    }
    match port.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err(HostError::InvalidPort),
    }
}

fn validate_dns_name(name: &str) -> Result<(), HostError> {
    if name.is_empty() || name.len() > 253 {
        return Err(HostError::Malformed);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(HostError::Malformed);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(HostError::Malformed);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(HostError::Malformed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercases_and_strips_port() {
        assert_eq!(hostname("API.Example.COM:8443").unwrap(), "api.example.com");
    }

    #[test]
    fn plain_hostname_passes_through_lowercased() {
        assert_eq!(hostname("Api.Example.com").unwrap(), "api.example.com");
    }

    #[test]
    fn ipv4_literal_with_port() {
        assert_eq!(hostname("127.0.0.1:8080").unwrap(), "127.0.0.1");
    }

    #[test]
    fn bracketed_ipv6_keeps_brackets_and_strips_port() {
        assert_eq!(hostname("[::1]:8080").unwrap(), "[::1]");
        assert_eq!(hostname("[::1]").unwrap(), "[::1]");
    }

    #[test]
    fn omitted_port_defaults_to_80() {
        let a = authority("api.example.com").unwrap();
        assert_eq!(a.host, "api.example.com");
        assert_eq!(a.port, DEFAULT_PORT);
        assert_eq!(authority("[::1]").unwrap().port, 80);
    }

    #[test]
    fn explicit_port_is_kept() {
        let a = authority("API.example.com:9090").unwrap();
        assert_eq!(a.host, "api.example.com");
        assert_eq!(a.port, 9090);
        assert_eq!(authority("[::1]:8443").unwrap().port, 8443);
    }

    #[test]
    fn explicit_port_80_equals_default() {
        assert_eq!(
            authority("api.example.com:80").unwrap(),
            authority("api.example.com").unwrap(),
        );
    }

    #[test]
    fn ipv6_is_canonicalized() {
        assert_eq!(hostname("[0:0:0:0:0:0:0:1]:8080").unwrap(), "[::1]");
        assert_eq!(hostname("[2001:DB8::1]").unwrap(), "[2001:db8::1]");
    }

    #[test]
    fn bracketed_non_ipv6_is_rejected() {
        assert_eq!(hostname("[1.2.3.4]"), Err(HostError::Malformed));
        assert_eq!(hostname("[not-an-address]"), Err(HostError::Malformed));
        assert_eq!(hostname("[::1%eth0]"), Err(HostError::Malformed));
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(hostname(""), Err(HostError::Empty));
    }

    #[test]
    fn rejects_whitespace_and_control() {
        assert_eq!(hostname("example.com "), Err(HostError::ForbiddenCharacter));
        assert_eq!(hostname("exa mple.com"), Err(HostError::ForbiddenCharacter));
        assert_eq!(
            hostname("example.com\r\nX: y"),
            Err(HostError::ForbiddenCharacter)
        );
    }

    #[test]
    fn rejects_userinfo() {
        assert_eq!(
            hostname("user@api.example.com"),
            Err(HostError::ForbiddenCharacter)
        );
        assert_eq!(
            hostname("api.example.com@evil.test"),
            Err(HostError::ForbiddenCharacter)
        );
    }

    #[test]
    fn rejects_wildcards_and_path_characters() {
        assert_eq!(hostname("*.example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("example.com/evil"), Err(HostError::Malformed));
    }

    #[test]
    fn rejects_empty_labels_and_trailing_dot() {
        assert_eq!(hostname(".example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("example..com"), Err(HostError::Malformed));
        assert_eq!(hostname("example.com."), Err(HostError::Malformed));
    }

    #[test]
    fn rejects_underscore_in_labels() {
        assert_eq!(hostname("api_x.example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("example.com_:8080"), Err(HostError::Malformed));
    }

    #[test]
    fn rejects_leading_or_trailing_hyphen_in_labels() {
        assert_eq!(hostname("-api.example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("api-.example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("a.-b.example.com"), Err(HostError::Malformed));
        assert_eq!(hostname("a.b-.example.com:80"), Err(HostError::Malformed));
    }

    #[test]
    fn accepts_inner_hyphen_in_labels() {
        assert_eq!(
            hostname("my-api.example-corp.com").unwrap(),
            "my-api.example-corp.com"
        );
    }

    #[test]
    fn rejects_bad_ports() {
        assert_eq!(hostname("example.com:"), Err(HostError::InvalidPort));
        assert_eq!(hostname("example.com:0"), Err(HostError::InvalidPort));
        assert_eq!(hostname("example.com:65536"), Err(HostError::InvalidPort));
        assert_eq!(hostname("example.com:abc"), Err(HostError::InvalidPort));
        assert_eq!(hostname("example.com:+443"), Err(HostError::InvalidPort));
    }

    #[test]
    fn rejects_multiple_colons_outside_brackets() {
        assert_eq!(hostname("::1"), Err(HostError::Malformed));
        assert_eq!(hostname("a:b:c"), Err(HostError::Malformed));
    }

    #[test]
    fn rejects_unclosed_bracket() {
        assert_eq!(hostname("[::1"), Err(HostError::Malformed));
    }

    #[test]
    fn tls_default_port_applies_only_when_requested() {
        assert_eq!(
            authority_with_default("a.test", TLS_DEFAULT_PORT)
                .unwrap()
                .port,
            443
        );
        assert_eq!(
            authority_with_default("a.test:8443", TLS_DEFAULT_PORT)
                .unwrap()
                .port,
            8443
        );
        assert_eq!(authority("a.test").unwrap().port, 80);
    }

    #[test]
    fn connect_target_requires_explicit_port() {
        let a = authority_explicit_port("Api.Example.com:443").unwrap();
        assert_eq!(a.host, "api.example.com");
        assert_eq!(a.port, 443);
        assert_eq!(authority_explicit_port("[::1]:8443").unwrap().port, 8443);
        assert_eq!(
            authority_explicit_port("api.example.com"),
            Err(HostError::MissingPort)
        );
        assert_eq!(
            authority_explicit_port("[::1]"),
            Err(HostError::MissingPort)
        );
    }

    #[test]
    fn connect_target_rejects_userinfo_port_zero_and_malformed_host() {
        assert_eq!(
            authority_explicit_port("user@api.example.com:443"),
            Err(HostError::ForbiddenCharacter)
        );
        assert_eq!(
            authority_explicit_port("api.example.com:0"),
            Err(HostError::InvalidPort)
        );
        assert_eq!(
            authority_explicit_port("*.example.com:443"),
            Err(HostError::Malformed)
        );
        assert_eq!(
            authority_explicit_port("api.example.com:"),
            Err(HostError::InvalidPort)
        );
    }
}
