//! Shared parsing helpers across vendor config parsers.

use interstellar_ir::PolicyDocument;
use std::collections::{HashMap, HashSet};

pub fn unquote(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Tokenize a CLI config line respecting single and double quotes (with `\"` escapes).
pub fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote.is_some() {
            escaped = true;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Join multi-line double-quoted strings (e.g. FortiGate certificates, banners, comments)
/// into logical single lines so block/edit/end state machines don't desynchronize.
pub fn join_multiline_quotes(text: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut buf = String::new();
    let mut in_quote = false;

    for raw in text.lines() {
        if !in_quote {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if count_unescaped_quotes(trimmed) % 2 == 1 {
                in_quote = true;
                buf.clear();
                buf.push_str(trimmed);
            } else {
                logical.push(trimmed.to_string());
            }
        } else {
            buf.push('\n');
            buf.push_str(raw);
            if count_unescaped_quotes(raw) % 2 == 1 {
                in_quote = false;
                logical.push(std::mem::take(&mut buf));
            }
        }
    }
    if !buf.is_empty() {
        logical.push(buf);
    }
    logical
}

fn count_unescaped_quotes(s: &str) -> usize {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            count += 1;
        }
    }
    count
}

/// Parse FortiGate `tcp-portrange` / `udp-portrange` strings such as:
/// - `"80 443"` -> `("80,443", None)`
/// - `"8000-8010 443"` -> `("8000-8010,443", None)`
/// - `"0-65535:0-65535"` or `"443:1024-65535"` -> `("443", Some("1024-65535"))`
pub fn parse_forti_portrange(raw: &str) -> (String, Option<String>) {
    let mut dst_ports = Vec::new();
    let mut src_ports = Vec::new();
    for tok in raw.split_whitespace() {
        if let Some((dst, src)) = tok.split_once(':') {
            if !dst.is_empty() {
                dst_ports.push(dst.to_string());
            }
            if !src.is_empty() {
                src_ports.push(src.to_string());
            }
        } else if !tok.is_empty() {
            dst_ports.push(tok.to_string());
        }
    }
    let dst = if dst_ports.is_empty() {
        "any".to_string()
    } else {
        dst_ports.join(",")
    };
    let src = if src_ports.is_empty() {
        None
    } else {
        Some(src_ports.join(","))
    };
    (dst, src)
}

/// Map common Cisco ASA named TCP/UDP ports to numeric port strings.
pub fn cisco_named_port(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "www" | "http" => Some("80"),
        "https" => Some("443"),
        "ssh" => Some("22"),
        "telnet" => Some("23"),
        "ftp" => Some("21"),
        "ftp-data" => Some("20"),
        "smtp" => Some("25"),
        "domain" | "dns" => Some("53"),
        "bootps" => Some("67"),
        "bootpc" => Some("68"),
        "tftp" => Some("69"),
        "pop3" => Some("110"),
        "sunrpc" | "rpc" => Some("111"),
        "ntp" => Some("123"),
        "netbios-ns" => Some("137"),
        "netbios-dgm" => Some("138"),
        "netbios-ssn" => Some("139"),
        "imap4" | "imap" => Some("143"),
        "snmp" => Some("161"),
        "snmptrap" => Some("162"),
        "bgp" => Some("179"),
        "ldap" => Some("389"),
        "isakmp" => Some("500"),
        "syslog" => Some("514"),
        "ldaps" => Some("636"),
        "citrix-ica" => Some("1494"),
        "sqlnet" => Some("1521"),
        "pptp" => Some("1723"),
        "sip" => Some("5060"),
        _ => None,
    }
}

/// Deterministic raw-name -> sanitized unique <=63-char name allocator within a namespace.
#[derive(Debug, Default)]
pub struct NameAllocator {
    raw_to_sanitized: HashMap<String, String>,
    used: HashSet<String>,
}

impl NameAllocator {
    pub fn alloc(&mut self, raw: &str) -> String {
        if let Some(existing) = self.raw_to_sanitized.get(raw) {
            return existing.clone();
        }
        let base = PolicyDocument::sanitize_name_max(raw, 63);
        let unique = if self.used.insert(base.clone()) {
            base
        } else {
            let mut n = 2usize;
            loop {
                let suffix = format!("_{n}");
                let mut candidate = base.clone();
                if 63 > suffix.len() && candidate.len() + suffix.len() > 63 {
                    candidate.truncate(63 - suffix.len());
                }
                candidate.push_str(&suffix);
                if self.used.insert(candidate.clone()) {
                    break candidate;
                }
                n += 1;
            }
        };
        self.raw_to_sanitized
            .insert(raw.to_string(), unique.clone());
        unique
    }

    pub fn resolve(&self, raw: &str) -> String {
        self.raw_to_sanitized
            .get(raw)
            .cloned()
            .unwrap_or_else(|| PolicyDocument::sanitize_name_max(raw, 63))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_multiline_quotes() {
        let input = "config system global\nset banner \"line1\nline2\nline3\"\nend";
        let out = join_multiline_quotes(input);
        assert_eq!(out.len(), 3);
        assert!(out[1].contains("line2"));
    }

    #[test]
    fn parses_forti_portranges() {
        assert_eq!(
            parse_forti_portrange("80 443"),
            ("80,443".into(), None)
        );
        assert_eq!(
            parse_forti_portrange("443:1024-65535"),
            ("443".into(), Some("1024-65535".into()))
        );
    }
}
