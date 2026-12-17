//! Juniper SRX `set` and hierarchical `{ ... }` config parser.

use crate::util::{tokenize, unquote};
use anyhow::Result;
use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{
    AddressGroup, AddressObject, AddressValue, IkeGateway, IpsecTunnel, NatRule, NatType,
    NetworkInterface, PolicyDocument, RuleAction, SecurityRule, SecurityZone, ServiceGroup,
    ServiceObject, ServiceValue, StaticRoute, Vendor,
};

pub fn parse_junos(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Juniper);

    let logical_lines: Vec<String> = if text.contains('{') {
        let flat = flatten_hierarchy(text);
        flat.lines()
            .chain(text.lines().filter(|l| l.trim_start().starts_with("set ")))
            .map(str::to_string)
            .collect()
    } else {
        text.lines().map(str::to_string).collect()
    };

    for raw in logical_lines {
        let line = strip_junos_comment_and_semi(raw.trim());
        if line.is_empty() || line.starts_with('#') || line.starts_with("/*") || line.contains("> show ") {
            continue;
        }
        let line = line.strip_prefix("set ").unwrap_or(line);
        let toks = tokenize(line);
        if toks.len() < 3 {
            continue;
        }

        if toks[0] == "system" && toks.get(1).map(|s| s.as_str()) == Some("host-name") {
            if let Some(n) = toks.get(2) {
                doc.source_name = Some(unquote(n));
            }
            continue;
        }

        // routing-options static route <prefix> next-hop <gw>
        if toks[0] == "routing-options"
            && toks.get(1).map(|s| s.as_str()) == Some("static")
            && toks.get(2).map(|s| s.as_str()) == Some("route")
        {
            if let Some(dst) = toks.get(3) {
                let gw = toks
                    .iter()
                    .position(|t| t == "next-hop")
                    .and_then(|p| toks.get(p + 1))
                    .map(|s| unquote(s));
                doc.static_routes.push(StaticRoute {
                    name: Some(format!("route_{}", doc.static_routes.len() + 1)),
                    destination: normalize_cidr(&unquote(dst), None),
                    gateway: gw,
                    interface: None,
                    distance: None,
                    description: None,
                });
            }
            continue;
        }

        // interfaces <IF> unit <U> family inet address <CIDR>
        if toks[0] == "interfaces" && toks.len() >= 3 {
            let base_if = PolicyDocument::sanitize_name(&unquote(&toks[1]));
            let mut ifname = base_if.clone();
            let mut ip_cidr = None;
            let mut vlan_id = None;
            if toks.get(2).map(|s| s.as_str()) == Some("unit") {
                if let Some(unit) = toks.get(3) {
                    let u = unquote(unit);
                    if u != "0" {
                        ifname = PolicyDocument::sanitize_name(&format!("{}.{}", base_if, u));
                    }
                    if let Some(pos) = toks.iter().position(|t| t == "vlan-id") {
                        vlan_id = toks.get(pos + 1).and_then(|v| v.parse::<u16>().ok());
                    }
                    if let Some(pos) = toks.iter().position(|t| t == "address") {
                        if let Some(addr) = toks.get(pos + 1) {
                            ip_cidr = Some(normalize_cidr(&unquote(addr), None));
                        }
                    }
                }
            } else if toks.get(2).map(|s| s.as_str()) == Some("vlan-id") {
                vlan_id = toks.get(3).and_then(|v| v.parse::<u16>().ok());
            }
            if let Some(existing) = doc.interfaces.iter_mut().find(|i| i.name == ifname) {
                if ip_cidr.is_some() {
                    existing.ip = ip_cidr;
                }
                if vlan_id.is_some() {
                    existing.vlan_id = vlan_id;
                }
            } else if ip_cidr.is_some() || vlan_id.is_some() || toks.get(2).map(|s| s.as_str()) == Some("unit") {
                doc.interfaces.push(NetworkInterface {
                    name: ifname,
                    ip: ip_cidr,
                    vlan_id,
                    parent: None,
                    zone: None,
                    role: None,
                    description: None,
                });
            }
            continue;
        }

        // security zones security-zone Z ...
        if toks[0] == "security"
            && toks.get(1).map(|s| s.as_str()) == Some("zones")
            && toks.get(2).map(|s| s.as_str()) == Some("security-zone")
            && toks.len() >= 5
        {
            let zname = PolicyDocument::sanitize_name(&unquote(&toks[3]));
            if !doc.zones.iter().any(|z| z.name == zname) {
                doc.zones.push(SecurityZone {
                    name: zname.clone(),
                    interfaces: vec![],
                    description: None,
                });
            }
            if toks[4] == "interfaces" {
                if let Some(ifn) = toks.get(5) {
                    let ifn = PolicyDocument::sanitize_name(&unquote(ifn));
                    if let Some(z) = doc.zones.iter_mut().find(|z| z.name == zname) {
                        if !z.interfaces.contains(&ifn) {
                            z.interfaces.push(ifn);
                        }
                    }
                }
            } else if toks[4] == "address-book" {
                // security zones security-zone Z address-book address NAME VAL
                parse_address_book_tail(&mut doc, &toks[5..]);
            }
            continue;
        }

        // security address-book global ...
        if toks[0] == "security"
            && toks.get(1).map(|s| s.as_str()) == Some("address-book")
            && toks.len() >= 4
        {
            parse_address_book_tail(&mut doc, &toks[3..]);
            continue;
        }

        // applications application NAME ...
        if toks[0] == "applications" && toks.get(1).map(|s| s.as_str()) == Some("application") {
            let name = PolicyDocument::sanitize_name(&unquote(&toks[2]));
            let mut proto: Option<String> = None;
            let mut dst_port: Option<String> = None;
            let mut src_port: Option<String> = None;
            let mut i = 3;
            while i < toks.len() {
                match toks[i].as_str() {
                    "protocol" => {
                        if let Some(p) = toks.get(i + 1) {
                            proto = Some(p.to_ascii_lowercase());
                            i += 2;
                            continue;
                        }
                    }
                    "destination-port" => {
                        if let Some(p) = toks.get(i + 1) {
                            dst_port = Some(unquote(p));
                            i += 2;
                            continue;
                        }
                    }
                    "source-port" => {
                        if let Some(p) = toks.get(i + 1) {
                            src_port = Some(unquote(p));
                            i += 2;
                            continue;
                        }
                    }
                    "term" => {
                        // skip term <tname> and keep scanning protocol/destination-port
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
                i += 1;
            }

            if let Some(existing) = doc.services.iter_mut().find(|s| s.name == name) {
                let (cur_proto, cur_port, cur_src) = match &existing.value {
                    ServiceValue::Tcp { port, source_port } => ("tcp", port.clone(), source_port.clone()),
                    ServiceValue::Udp { port, source_port } => ("udp", port.clone(), source_port.clone()),
                    _ => ("tcp", "any".into(), None),
                };
                let final_proto = proto.as_deref().unwrap_or(cur_proto);
                let final_port = dst_port.unwrap_or(cur_port);
                let final_src = src_port.or(cur_src);
                existing.value = match final_proto {
                    "udp" => ServiceValue::Udp {
                        port: final_port,
                        source_port: final_src,
                    },
                    "icmp" | "icmp6" => ServiceValue::Icmp {
                        icmp_type: None,
                        icmp_code: None,
                    },
                    _ => ServiceValue::Tcp {
                        port: final_port,
                        source_port: final_src,
                    },
                };
            } else {
                let final_proto = proto.as_deref().unwrap_or("tcp");
                let final_port = dst_port.unwrap_or_else(|| "any".into());
                let val = match final_proto {
                    "udp" => ServiceValue::Udp {
                        port: final_port,
                        source_port: src_port,
                    },
                    "icmp" | "icmp6" => ServiceValue::Icmp {
                        icmp_type: None,
                        icmp_code: None,
                    },
                    _ => ServiceValue::Tcp {
                        port: final_port,
                        source_port: src_port,
                    },
                };
                doc.services.push(ServiceObject {
                    name,
                    value: val,
                    description: None,
                });
            }
            continue;
        }

        // applications application-set NAME application MEM
        if toks[0] == "applications" && toks.get(1).map(|s| s.as_str()) == Some("application-set") {
            let gname = PolicyDocument::sanitize_name(&unquote(&toks[2]));
            if matches!(
                toks.get(3).map(|s| s.as_str()),
                Some("application") | Some("application-set")
            ) {
                if let Some(m) = toks.get(4) {
                    let member = PolicyDocument::sanitize_name(&unquote(m));
                    if let Some(g) = doc.service_groups.iter_mut().find(|g| g.name == gname) {
                        if !g.members.contains(&member) {
                            g.members.push(member);
                        }
                    } else {
                        doc.service_groups.push(ServiceGroup {
                            name: gname,
                            members: vec![member],
                            description: None,
                        });
                    }
                }
            }
            continue;
        }

        // security policies (from-zone A to-zone B | global) policy NAME ...
        if toks[0] == "security" && toks.get(1).map(|s| s.as_str()) == Some("policies") {
            let (from, to, pname, tail_idx) = if toks.get(2).map(|s| s.as_str()) == Some("global")
                && toks.get(3).map(|s| s.as_str()) == Some("policy")
                && toks.len() >= 5
            {
                (
                    "any".to_string(),
                    "any".to_string(),
                    PolicyDocument::sanitize_name(&unquote(&toks[4])),
                    5usize,
                )
            } else if toks.len() >= 8
                && toks[2] == "from-zone"
                && toks[4] == "to-zone"
                && toks[6] == "policy"
            {
                (
                    PolicyDocument::sanitize_name(&unquote(&toks[3])),
                    PolicyDocument::sanitize_name(&unquote(&toks[5])),
                    PolicyDocument::sanitize_name(&unquote(&toks[7])),
                    8usize,
                )
            } else {
                continue;
            };
            if !doc.security_rules.iter().any(|r| r.name == pname) {
                doc.security_rules.push(SecurityRule {
                    name: pname.clone(),
                    from_zones: vec![from],
                    to_zones: vec![to],
                    description: Some("junos policy".into()),
                    tags: vec!["junos".into()],
                    ..Default::default()
                });
            }
            let r = doc
                .security_rules
                .iter_mut()
                .find(|r| r.name == pname)
                .expect("rule just ensured");
            if toks.get(tail_idx).map(|s| s.as_str()) == Some("match") {
                match toks.get(tail_idx + 1).map(|s| s.as_str()) {
                    Some("source-address") => {
                        for tok in &toks[tail_idx + 2..] {
                            let v = normalize(tok);
                            if r.source == ["any".to_string()] {
                                r.source = vec![v];
                            } else if !r.source.contains(&v) {
                                r.source.push(v);
                            }
                        }
                    }
                    Some("destination-address") => {
                        for tok in &toks[tail_idx + 2..] {
                            let v = normalize(tok);
                            if r.destination == ["any".to_string()] {
                                r.destination = vec![v];
                            } else if !r.destination.contains(&v) {
                                r.destination.push(v);
                            }
                        }
                    }
                    Some("application") => {
                        for tok in &toks[tail_idx + 2..] {
                            let v = normalize(tok);
                            if r.service == ["any".to_string()] {
                                r.service = vec![v];
                            } else if !r.service.contains(&v) {
                                r.service.push(v);
                            }
                        }
                    }
                    _ => {}
                }
            } else if toks.get(tail_idx).map(|s| s.as_str()) == Some("then") {
                match toks.get(tail_idx + 1).map(|s| s.as_str()) {
                    Some("permit") => r.action = RuleAction::Allow,
                    Some("deny") => r.action = RuleAction::Deny,
                    Some("reject") => r.action = RuleAction::ResetBoth,
                    _ => {}
                }
            }
            continue;
        }

        // security nat source|destination|static ...
        if toks[0] == "security" && toks.get(1).map(|s| s.as_str()) == Some("nat") {
            let nat_dir = toks.get(2).map(|s| s.as_str()).unwrap_or("");
            if toks.get(3).map(|s| s.as_str()) == Some("pool") && toks.len() >= 7 {
                // security nat source|destination pool NAME address IP[/mask]
                let pname = PolicyDocument::sanitize_name(&unquote(&toks[4]));
                if toks[5] == "address" {
                    let addr = normalize_cidr(&unquote(&toks[6]), None);
                    if !doc.addresses.iter().any(|a| a.name == pname) {
                        doc.addresses.push(AddressObject {
                            name: pname,
                            value: AddressValue::IpNetmask { value: addr },
                            description: Some("junos nat pool".into()),
                            tags: vec!["junos-nat-pool".into()],
                            associated_interface: None,
                        });
                    }
                }
                continue;
            }
            if toks.get(3).map(|s| s.as_str()) == Some("rule-set") && toks.len() >= 7 {
                let rs_name = PolicyDocument::sanitize_name(&unquote(&toks[4]));
                let nat_type = match nat_dir {
                    "destination" => NatType::Destination,
                    "static" => NatType::Static,
                    _ => NatType::Source,
                };
                if toks[5] == "from" && toks.get(6).map(|s| s.as_str()) == Some("zone") {
                    if let Some(z) = toks.get(7) {
                        let z = normalize(z);
                        for n in doc
                            .nat_rules
                            .iter_mut()
                            .filter(|n| n.description.as_deref() == Some(rs_name.as_str()))
                        {
                            n.from_zones = vec![z.clone()];
                        }
                    }
                    continue;
                }
                if toks[5] == "rule" {
                    let rname = PolicyDocument::sanitize_name(&unquote(&toks[6]));
                    if !doc.nat_rules.iter().any(|n| n.name == rname) {
                        doc.nat_rules.push(NatRule {
                            name: rname.clone(),
                            nat_type,
                            description: Some(rs_name.clone()),
                            ..Default::default()
                        });
                    }
                    let n = doc.nat_rules.iter_mut().find(|n| n.name == rname).unwrap();
                    let sub = toks.get(7).map(|s| s.as_str());
                    if sub == Some("match") {
                        match toks.get(8).map(|s| s.as_str()) {
                            Some("source-address-name") | Some("source-address") => {
                                if let Some(v) = toks.get(9) {
                                    n.source = vec![normalize(v)];
                                }
                            }
                            Some("destination-address-name") | Some("destination-address") => {
                                if let Some(v) = toks.get(9) {
                                    n.destination = vec![normalize(v)];
                                }
                            }
                            _ => {}
                        }
                    } else if sub == Some("then") {
                        match toks.get(8).map(|s| s.as_str()) {
                            Some("source-nat") => {
                                if toks.get(9).map(|s| s.as_str()) == Some("off") {
                                    n.disabled = true;
                                    n.description = Some("junos no-nat exemption".into());
                                } else if toks.get(9).map(|s| s.as_str()) == Some("interface") {
                                    n.source_translation_interface = Some(
                                        n.to_zones
                                            .first()
                                            .filter(|z| *z != "any")
                                            .cloned()
                                            .unwrap_or_else(|| "egress_if".into()),
                                    );
                                } else if toks.get(9).map(|s| s.as_str()) == Some("pool") {
                                    if let Some(p) = toks.get(10) {
                                        n.translated_source = Some(normalize(p));
                                    }
                                }
                            }
                            Some("destination-nat") => {
                                if toks.get(9).map(|s| s.as_str()) == Some("off") {
                                    n.disabled = true;
                                    n.description = Some("junos no-nat exemption".into());
                                } else if toks.get(9).map(|s| s.as_str()) == Some("pool") {
                                    if let Some(p) = toks.get(10) {
                                        n.translated_destination = Some(normalize(p));
                                    }
                                }
                            }
                            Some("static-nat") => {
                                if toks.get(9).map(|s| s.as_str()) == Some("off") {
                                    n.disabled = true;
                                    n.description = Some("junos no-nat exemption".into());
                                } else if toks.get(9).map(|s| s.as_str()) == Some("prefix") {
                                    if let Some(p) = toks.get(10) {
                                        let p_norm = normalize_cidr(&unquote(p), None);
                                        let obj_name = PolicyDocument::sanitize_name(&format!(
                                            "snat_{}",
                                            p_norm.replace(['.', '/'], "_")
                                        ));
                                        if !doc.addresses.iter().any(|a| a.name == obj_name) {
                                            doc.addresses.push(AddressObject {
                                                name: obj_name.clone(),
                                                value: AddressValue::IpNetmask { value: p_norm },
                                                ..Default::default()
                                            });
                                        }
                                        n.translated_destination = Some(obj_name);
                                    }
                                } else if toks.get(9).map(|s| s.as_str()) == Some("prefix-name") {
                                    if let Some(p) = toks.get(10) {
                                        n.translated_destination = Some(normalize(p));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            continue;
        }

        // security ike gateway NAME address IP
        if toks[0] == "security"
            && toks.get(1).map(|s| s.as_str()) == Some("ike")
            && toks.get(2).map(|s| s.as_str()) == Some("gateway")
            && toks.len() >= 5
        {
            let gname = PolicyDocument::sanitize_name(&unquote(&toks[3]));
            if !doc.ike_gateways.iter().any(|g| g.name == gname) {
                doc.ike_gateways.push(IkeGateway {
                    name: gname.clone(),
                    peer_ip: "0.0.0.0".into(),
                    local_ip: None,
                    pre_shared_key: None,
                    ike_version: "ikev2".into(),
                });
            }
            if toks[4] == "address" {
                if let Some(ip) = toks.get(5) {
                    if let Some(g) = doc.ike_gateways.iter_mut().find(|g| g.name == gname) {
                        g.peer_ip = unquote(ip);
                    }
                }
            }
            continue;
        }

        // security ipsec vpn NAME ike gateway GW
        if toks[0] == "security"
            && toks.get(1).map(|s| s.as_str()) == Some("ipsec")
            && toks.get(2).map(|s| s.as_str()) == Some("vpn")
            && toks.len() >= 5
        {
            let tname = PolicyDocument::sanitize_name(&unquote(&toks[3]));
            if !doc.ipsec_tunnels.iter().any(|t| t.name == tname) {
                doc.ipsec_tunnels.push(IpsecTunnel {
                    name: tname.clone(),
                    ike_gateway: String::new(),
                    tunnel_interface: None,
                    proxy_ids: vec![],
                });
            }
            if toks[4] == "ike" && toks.get(5).map(|s| s.as_str()) == Some("gateway") {
                if let Some(gw) = toks.get(6) {
                    if let Some(t) = doc.ipsec_tunnels.iter_mut().find(|t| t.name == tname) {
                        t.ike_gateway = PolicyDocument::sanitize_name(&unquote(gw));
                    }
                }
            }
        }
    }

    crate::builtins::materialize_builtin_services(&mut doc);
    doc.normalize_names(63);
    Ok(doc)
}

fn parse_address_book_tail(doc: &mut PolicyDocument, tail: &[String]) {
    // Expect: `address NAME VAL` or `address-set NAME address MEM`
    if tail.len() >= 3 && tail[0] == "address" {
        let name = PolicyDocument::sanitize_name(&unquote(&tail[1]));
        let value = unquote(&tail[2]);
        let addr = if value.contains('-') && !value.contains('/') {
            let mut parts = value.split('-');
            AddressValue::IpRange {
                from: parts.next().unwrap_or("0.0.0.0").into(),
                to: parts.next().unwrap_or("0.0.0.0").into(),
            }
        } else {
            AddressValue::IpNetmask {
                value: normalize_cidr(&value, None),
            }
        };
        if !doc.addresses.iter().any(|a| a.name == name) {
            doc.addresses.push(AddressObject {
                name,
                value: addr,
                tags: vec!["junos".into()],
                ..Default::default()
            });
        }
    } else if tail.len() >= 4 && tail[0] == "address-set" {
        let gname = PolicyDocument::sanitize_name(&unquote(&tail[1]));
        if tail[2] == "address" || tail[2] == "address-set" {
            let member = PolicyDocument::sanitize_name(&unquote(&tail[3]));
            if let Some(g) = doc.address_groups.iter_mut().find(|g| g.name == gname) {
                if !g.members.contains(&member) {
                    g.members.push(member);
                }
            } else {
                doc.address_groups.push(AddressGroup {
                    name: gname,
                    members: vec![member],
                    description: None,
                });
            }
        }
    }
}

fn normalize(s: &str) -> String {
    let u = unquote(s);
    if u.eq_ignore_ascii_case("any") || u.eq_ignore_ascii_case("any-ipv4") {
        "any".into()
    } else {
        PolicyDocument::sanitize_name(&u)
    }
}

fn strip_junos_comment_and_semi(s: &str) -> &str {
    let no_comment = match s.find("##") {
        Some(idx) => &s[..idx],
        None => s,
    };
    no_comment.trim().trim_end_matches(';').trim()
}

/// Brace flattener that turns indented Junos hierarchy into `set`-like paths,
/// handling `;` terminators, `[ list ]` leaf blocks, and `##` inline comments.
fn flatten_hierarchy(text: &str) -> String {
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = strip_junos_comment_and_semi(raw.trim());
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("/*")
            || line.starts_with("set ")
            || line.contains("> show ")
        {
            continue;
        }
        if line == "}" {
            stack.pop();
            continue;
        }
        if let Some(rest) = line.strip_suffix('{') {
            let name = rest.trim().to_string();
            if !name.is_empty() {
                stack.push(name);
            }
            continue;
        }
        // Handle inline `[ a b ]` lists (e.g. `source-address [ A B ]`)
        if let Some(lb) = line.find('[') {
            if let Some(rb) = line.rfind(']') {
                let prefix = line[..lb].trim();
                let items = line[lb + 1..rb].split_whitespace();
                for item in items {
                    let mut path = stack.clone();
                    if !prefix.is_empty() {
                        path.push(prefix.to_string());
                    }
                    path.push(item.to_string());
                    out.push(path.join(" "));
                }
                continue;
            }
        }
        let mut path = stack.clone();
        path.push(line.to_string());
        out.push(path.join(" "));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_apps_brace_config_and_dest_nat() {
        let sample = r#"
root@srx> show configuration
system {
    host-name srx-prod; ## SECRET-DATA
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
            }
            address-book {
                address WEB 10.1.1.10/32;
            }
        }
    }
}
set applications application APP_8443 protocol tcp
set applications application APP_8443 destination-port 8443
set applications application-set WEB_APPS application APP_8443
set security nat destination pool WEB_POOL address 10.1.1.10/32
set security nat destination rule-set DNAT rule R1 match destination-address 203.0.113.10/32
set security nat destination rule-set DNAT rule R1 then destination-nat pool WEB_POOL
"#;
        let doc = parse_junos(sample).unwrap();
        assert_eq!(doc.source_name.as_deref(), Some("srx-prod"));
        assert_eq!(doc.zones.len(), 1);
        assert_eq!(doc.addresses.len(), 2);
        assert_eq!(doc.services.len(), 1);
        assert_eq!(
            doc.services[0].value,
            ServiceValue::Tcp {
                port: "8443".into(),
                source_port: None
            }
        );
        assert_eq!(doc.service_groups.len(), 1);
        assert_eq!(doc.nat_rules[0].nat_type, NatType::Destination);
    }
}
