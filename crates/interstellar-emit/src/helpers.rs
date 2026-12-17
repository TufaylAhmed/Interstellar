//! Shared helpers for PAN-OS XML and CLI `set` emitters to keep object name
//! disambiguation, fail-closed rule disabling, and NAT service splitting consistent.

use interstellar_ir::{NatRule, PolicyDocument, SecurityRule, ServiceValue};
use std::collections::{HashMap, HashSet};

pub(crate) struct PreparedServices {
    pub tcpudp_entries: Vec<(String, String, String)>,
    pub tcpudp_map: HashMap<String, (String, String)>,
    pub any_svcs: HashSet<String>,
}

pub(crate) fn normalize_panos_port(port: &str) -> &str {
    let t = port.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("any") || t.eq_ignore_ascii_case("all") {
        "0-65535"
    } else {
        t
    }
}

pub(crate) fn normalize_optional_port(port: Option<&str>) -> Option<&str> {
    port.map(str::trim).filter(|p| {
        !p.is_empty() && !p.eq_ignore_ascii_case("any") && !p.eq_ignore_ascii_case("all")
    })
}

pub(crate) fn prepare_services(doc: &PolicyDocument) -> PreparedServices {
    let mut used: HashSet<String> = doc
        .services
        .iter()
        .map(|s| s.name.clone())
        .chain(doc.service_groups.iter().map(|g| g.name.clone()))
        .collect();

    let mut tcpudp_entries = Vec::new();
    let mut tcpudp_map = HashMap::new();
    let mut any_svcs = HashSet::new();

    for s in &doc.services {
        match &s.value {
            ServiceValue::TcpUdp { .. } => {
                let tcp_name = alloc_suffixed(&s.name, "_tcp", &mut used);
                let udp_name = alloc_suffixed(&s.name, "_udp", &mut used);
                tcpudp_entries.push((s.name.clone(), tcp_name.clone(), udp_name.clone()));
                tcpudp_map.insert(s.name.clone(), (tcp_name, udp_name));
            }
            ServiceValue::Icmp { .. } | ServiceValue::Protocol { .. } | ServiceValue::Any => {
                any_svcs.insert(s.name.clone());
            }
            ServiceValue::Tcp { .. } | ServiceValue::Udp { .. } => {}
        }
    }

    PreparedServices {
        tcpudp_entries,
        tcpudp_map,
        any_svcs,
    }
}

pub(crate) struct ResolvedSecurityRule {
    pub source: Vec<String>,
    pub destination: Vec<String>,
    pub service: Vec<String>,
    pub disabled: bool,
    pub description: Option<String>,
}

pub(crate) fn resolve_security_rule(
    r: &SecurityRule,
    country_map: &HashMap<&str, &str>,
    non_ip_addrs: &HashSet<&str>,
    any_svcs: &HashSet<String>,
) -> ResolvedSecurityRule {
    let (source, src_all_dropped) = map_rule_addrs(&r.source, country_map, non_ip_addrs);
    let (destination, dst_all_dropped) = map_rule_addrs(&r.destination, country_map, non_ip_addrs);

    let mut service: Vec<String> = Vec::new();
    for s in &r.service {
        let mapped = if any_svcs.contains(s.as_str()) {
            "any".to_string()
        } else {
            s.clone()
        };
        if !service.contains(&mapped) {
            service.push(mapped);
        }
    }
    if service.is_empty() {
        service.push("any".into());
    }

    let isdb_open_dst = !r.internet_services.is_empty()
        && destination
            .iter()
            .all(|d| d.eq_ignore_ascii_case("any"));

    let mut disabled = r.disabled;
    let mut description = r.description.clone();
    if !disabled && (src_all_dropped || dst_all_dropped || isdb_open_dst) {
        disabled = true;
        let tag = "[REVIEW-UNMAPPED: disabled for safety]";
        description = Some(match description {
            Some(d) if d.contains(tag) => d,
            Some(d) if !d.is_empty() => format!("{tag} {d}"),
            _ => tag.to_string(),
        });
    }

    ResolvedSecurityRule {
        source,
        destination,
        service,
        disabled,
        description,
    }
}

fn map_rule_addrs(
    list: &[String],
    country_map: &HashMap<&str, &str>,
    non_ip_addrs: &HashSet<&str>,
) -> (Vec<String>, bool) {
    let had_non_any = list
        .iter()
        .any(|m| !matches!(m.to_ascii_lowercase().as_str(), "any" | "all"));
    let mut out: Vec<String> = Vec::new();
    for m in list {
        if non_ip_addrs.contains(m.as_str()) {
            continue;
        }
        let mapped = country_map
            .get(m.as_str())
            .map(|c| (*c).to_string())
            .unwrap_or_else(|| m.clone());
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    let all_dropped = had_non_any && out.is_empty();
    if out.is_empty() {
        out.push("any".into());
    }
    (out, all_dropped)
}

pub(crate) struct ResolvedNatEmit<'a> {
    pub name: String,
    pub rule: &'a NatRule,
    pub service: Option<String>,
}

pub(crate) fn expand_nat_rules<'a>(
    doc: &'a PolicyDocument,
    svcs: &PreparedServices,
) -> Vec<ResolvedNatEmit<'a>> {
    let svc_groups: HashSet<&str> = doc.service_groups.iter().map(|g| g.name.as_str()).collect();
    let mut used: HashSet<String> = doc.nat_rules.iter().map(|n| n.name.clone()).collect();
    let mut out = Vec::new();

    for n in &doc.nat_rules {
        if n.service.len() == 1 {
            let s0 = &n.service[0];
            if let Some((tcp_s, udp_s)) = svcs.tcpudp_map.get(s0) {
                let tcp_name = alloc_suffixed(&n.name, "_tcp", &mut used);
                let udp_name = alloc_suffixed(&n.name, "_udp", &mut used);
                out.push(ResolvedNatEmit {
                    name: tcp_name,
                    rule: n,
                    service: Some(tcp_s.clone()),
                });
                out.push(ResolvedNatEmit {
                    name: udp_name,
                    rule: n,
                    service: Some(udp_s.clone()),
                });
                continue;
            }
            if s0 != "any" && !svcs.any_svcs.contains(s0) && !svc_groups.contains(s0.as_str()) {
                out.push(ResolvedNatEmit {
                    name: n.name.clone(),
                    rule: n,
                    service: Some(s0.clone()),
                });
                continue;
            }
        }
        out.push(ResolvedNatEmit {
            name: n.name.clone(),
            rule: n,
            service: None,
        });
    }
    out
}

fn alloc_suffixed(base: &str, suffix: &str, used: &mut HashSet<String>) -> String {
    let prefix_max = 63usize.saturating_sub(suffix.len());
    let prefix = if base.len() > prefix_max {
        &base[..prefix_max]
    } else {
        base
    };
    let candidate = format!("{prefix}{suffix}");
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let mut n = 2usize;
    loop {
        let ext = format!("{suffix}_{n}");
        let pmax = 63usize.saturating_sub(ext.len());
        let p = if base.len() > pmax { &base[..pmax] } else { base };
        let c = format!("{p}{ext}");
        if used.insert(c.clone()) {
            return c;
        }
        n += 1;
    }
}
