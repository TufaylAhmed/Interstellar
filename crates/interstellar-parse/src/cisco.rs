//! Cisco ASA / IOS-style ACL, object, interface, route, and NAT parser.

use crate::util::{cisco_named_port, tokenize, unquote};
use anyhow::Result;
use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{
    AddressGroup, AddressObject, AddressValue, NatRule, NatType, NetworkInterface, PolicyDocument,
    RuleAction, SecurityRule, SecurityZone, ServiceGroup, ServiceObject, ServiceValue, StaticRoute,
    Vendor,
};
use std::collections::{BTreeMap, HashSet};

pub fn parse_cisco(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Cisco);
    let mut obj_network: Option<AddressObject> = None;
    let mut obj_service: Option<ServiceObject> = None;
    let mut grp_network: Option<AddressGroup> = None;
    let mut grp_service: Option<ServiceGroup> = None;
    let mut cur_iface: Option<NetworkInterface> = None;
    let mut acl_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut acl_bindings: Vec<(String, String, String)> = Vec::new(); // (acl_name, dir, zone)
    let mut defined_addrs: HashSet<String> = HashSet::new();
    let mut defined_svcs: HashSet<String> = HashSet::new();

    for raw in text.lines() {
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with(':') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("asa version") || lower.starts_with("pix version") {
            doc.source_version = Some(line.to_string());
            continue;
        }

        let toks = tokenize(line);
        if toks.is_empty() {
            continue;
        }
        let head = toks[0].to_ascii_lowercase();

        // Treat `nat` as top-level only if unindented OR not inside an `object network` block.
        let is_top = matches!(
            head.as_str(),
            "object"
                | "object-group"
                | "access-list"
                | "access-group"
                | "interface"
                | "route"
                | "hostname"
        ) || (head == "nat" && (!indented || obj_network.is_none()));

        if is_top {
            flush_cisco(
                &mut doc,
                &mut obj_network,
                &mut obj_service,
                &mut grp_network,
                &mut grp_service,
                &mut cur_iface,
                &mut defined_addrs,
            );
        }

        match head.as_str() {
            "hostname" => {
                if toks.len() > 1 {
                    doc.source_name = Some(unquote(&toks[1]));
                }
            }
            "interface" if toks.len() >= 2 => {
                cur_iface = Some(NetworkInterface {
                    name: PolicyDocument::sanitize_name(&toks[1]),
                    ip: None,
                    vlan_id: None,
                    parent: None,
                    zone: None,
                    role: None,
                    description: None,
                });
            }
            "nameif" if cur_iface.is_some() && toks.len() >= 2 => {
                let zone_name = PolicyDocument::sanitize_name(&unquote(&toks[1]));
                if let Some(i) = cur_iface.as_mut() {
                    i.zone = Some(zone_name.clone());
                    let ifname = i.name.clone();
                    if let Some(z) = doc.zones.iter_mut().find(|z| z.name == zone_name) {
                        if !z.interfaces.contains(&ifname) {
                            z.interfaces.push(ifname);
                        }
                    } else {
                        doc.zones.push(SecurityZone {
                            name: zone_name,
                            interfaces: vec![ifname],
                            description: None,
                        });
                    }
                }
            }
            "ip" if cur_iface.is_some()
                && toks.len() >= 4
                && toks[1].eq_ignore_ascii_case("address") =>
            {
                if let Some(i) = cur_iface.as_mut() {
                    i.ip = Some(normalize_cidr(&toks[2], Some(&toks[3])));
                }
            }
            "vlan" if cur_iface.is_some() && toks.len() >= 2 => {
                if let Some(i) = cur_iface.as_mut() {
                    i.vlan_id = toks[1].parse::<u16>().ok();
                }
            }
            "route" if toks.len() >= 5 => {
                // route outside 0.0.0.0 0.0.0.0 203.0.113.1 [dist]
                let iface = PolicyDocument::sanitize_name(&toks[1]);
                let dst = normalize_cidr(&toks[2], Some(&toks[3]));
                let gw = toks[4].clone();
                let dist = toks.get(5).and_then(|s| s.parse::<u32>().ok());
                doc.static_routes.push(StaticRoute {
                    name: Some(format!("route_{}", doc.static_routes.len() + 1)),
                    destination: dst,
                    gateway: Some(gw),
                    interface: Some(iface),
                    distance: dist,
                    description: None,
                });
            }
            "object" if toks.len() >= 3 => {
                let kind = toks[1].to_ascii_lowercase();
                let name = PolicyDocument::sanitize_name(&unquote(&toks[2]));
                match kind.as_str() {
                    "network" => {
                        obj_network = Some(AddressObject {
                            name,
                            ..Default::default()
                        });
                    }
                    "service" => {
                        obj_service = Some(ServiceObject {
                            name,
                            ..Default::default()
                        });
                    }
                    _ => {
                        doc.warnings
                            .push(format!("unsupported object kind: {kind}"));
                    }
                }
            }
            "subnet" | "host" | "range" | "fqdn" if obj_network.is_some() => {
                if let Some(a) = obj_network.as_mut() {
                    match head.as_str() {
                        "host" if toks.len() >= 2 => {
                            a.value = AddressValue::IpNetmask {
                                value: normalize_cidr(&toks[1], None),
                            };
                        }
                        "subnet" if toks.len() >= 3 => {
                            a.value = AddressValue::IpNetmask {
                                value: normalize_cidr(&toks[1], Some(&toks[2])),
                            };
                        }
                        "range" if toks.len() >= 3 => {
                            a.value = AddressValue::IpRange {
                                from: toks[1].clone(),
                                to: toks[2].clone(),
                            };
                        }
                        "fqdn" if toks.len() >= 2 => {
                            let v = if toks[1].eq_ignore_ascii_case("v4")
                                || toks[1].eq_ignore_ascii_case("v6")
                            {
                                toks.get(2).cloned().unwrap_or_default()
                            } else {
                                toks[1].clone()
                            };
                            a.value = AddressValue::Fqdn { value: v };
                        }
                        _ => {}
                    }
                }
            }
            "nat" if indented && obj_network.is_some() => {
                // Object-level auto-NAT: `nat (inside,outside) static X` or `dynamic interface`
                if let Some(obj) = obj_network.as_ref() {
                    let nat = parse_cisco_object_nat(&obj.name, &toks, line, doc.nat_rules.len() + 1);
                    doc.nat_rules.push(nat);
                }
            }
            "service" if obj_service.is_some() && toks.len() >= 2 => {
                if let Some(s) = obj_service.as_mut() {
                    let proto = toks[1].to_ascii_lowercase();
                    let port = parse_asa_port_expr(&toks, 2);
                    s.value = match proto.as_str() {
                        "tcp" => ServiceValue::Tcp {
                            port,
                            source_port: None,
                        },
                        "udp" => ServiceValue::Udp {
                            port,
                            source_port: None,
                        },
                        "tcp-udp" => ServiceValue::TcpUdp {
                            port,
                            udp_port: None,
                            source_port: None,
                        },
                        "icmp" | "icmp6" => ServiceValue::Icmp {
                            icmp_type: None,
                            icmp_code: None,
                        },
                        _ => ServiceValue::Any,
                    };
                }
            }
            "object-group" if toks.len() >= 3 => {
                let kind = toks[1].to_ascii_lowercase();
                let name = PolicyDocument::sanitize_name(&unquote(&toks[2]));
                match kind.as_str() {
                    "network" => {
                        grp_network = Some(AddressGroup {
                            name,
                            members: vec![],
                            description: None,
                        });
                    }
                    "service" => {
                        grp_service = Some(ServiceGroup {
                            name,
                            members: vec![],
                            description: None,
                        });
                    }
                    _ => {}
                }
            }
            "network-object" if grp_network.is_some() => {
                if let Some(g) = grp_network.as_mut() {
                    if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("object") {
                        g.members
                            .push(PolicyDocument::sanitize_name(&unquote(&toks[2])));
                    } else if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("host") {
                        let host = toks[2].clone();
                        let n = ensure_inline_addr(
                            &mut doc,
                            &mut defined_addrs,
                            &format!("host_{host}"),
                            normalize_cidr(&host, None),
                        );
                        g.members.push(n);
                    } else if toks.len() >= 3 {
                        let cidr = normalize_cidr(&toks[1], Some(&toks[2]));
                        let n = ensure_inline_addr(
                            &mut doc,
                            &mut defined_addrs,
                            &format!("net_{}", cidr.replace(['.', '/'], "_")),
                            cidr,
                        );
                        g.members.push(n);
                    }
                }
            }
            "service-object" | "port-object" if grp_service.is_some() => {
                if let Some(g) = grp_service.as_mut() {
                    if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("object") {
                        g.members
                            .push(PolicyDocument::sanitize_name(&unquote(&toks[2])));
                    } else if toks.len() >= 2 {
                        let (proto, start_idx) = if head == "port-object" {
                            ("tcp".to_string(), 1usize)
                        } else {
                            (toks[1].to_ascii_lowercase(), 2usize)
                        };
                        let port = parse_asa_port_expr(&toks, start_idx);
                        let n = PolicyDocument::sanitize_name(&format!("{proto}_{port}"));
                        if defined_svcs.insert(n.clone()) {
                            doc.services.push(ServiceObject {
                                name: n.clone(),
                                value: match proto.as_str() {
                                    "udp" => ServiceValue::Udp {
                                        port,
                                        source_port: None,
                                    },
                                    "tcp-udp" => ServiceValue::TcpUdp {
                                        port,
                                        udp_port: None,
                                        source_port: None,
                                    },
                                    "icmp" | "icmp6" => ServiceValue::Icmp {
                                        icmp_type: None,
                                        icmp_code: None,
                                    },
                                    _ => ServiceValue::Tcp {
                                        port,
                                        source_port: None,
                                    },
                                },
                                description: None,
                            });
                        }
                        g.members.push(n);
                    }
                }
            }
            "group-object" => {
                if toks.len() >= 2 {
                    let member = PolicyDocument::sanitize_name(&unquote(&toks[1]));
                    if let Some(g) = grp_network.as_mut() {
                        g.members.push(member);
                    } else if let Some(g) = grp_service.as_mut() {
                        g.members.push(member);
                    }
                }
            }
            "access-group" if toks.len() >= 5 => {
                // access-group OUTSIDE_IN in interface outside
                let acl_name = PolicyDocument::sanitize_name(&toks[1]);
                let dir = toks[2].to_ascii_lowercase();
                if let Some(if_pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("interface")) {
                    if let Some(zone) = toks.get(if_pos + 1) {
                        acl_bindings.push((acl_name, dir, PolicyDocument::sanitize_name(zone)));
                    }
                }
            }
            "access-list" if toks.len() >= 4 => {
                let acl_name = PolicyDocument::sanitize_name(&toks[1]);
                let idx = acl_counts.entry(acl_name.clone()).or_insert(0);
                *idx += 1;
                let n = *idx;

                let inactive = toks.iter().any(|t| t.eq_ignore_ascii_case("inactive"));

                let mut i = 2usize;
                let mut extended = false;
                if toks[i].eq_ignore_ascii_case("extended") {
                    extended = true;
                    i += 1;
                } else if toks[i].eq_ignore_ascii_case("standard") {
                    i += 1;
                }
                if i >= toks.len() {
                    continue;
                }
                let action = match toks[i].to_ascii_lowercase().as_str() {
                    "permit" => RuleAction::Allow,
                    "deny" => RuleAction::Deny,
                    _ => continue,
                };
                i += 1;

                let mut service = vec!["any".into()];
                let mut source = vec!["any".into()];
                let mut destination = vec!["any".into()];

                if extended && i < toks.len() {
                    let proto = toks[i].to_ascii_lowercase();
                    i += 1;
                    if proto != "ip" && proto != "any" {
                        if (proto == "object" || proto == "object-group") && i < toks.len() {
                            service = vec![PolicyDocument::sanitize_name(&toks[i])];
                            i += 1;
                        } else if proto == "tcp" || proto == "udp" || proto == "icmp" {
                            service = vec![proto];
                        } else {
                            service = vec![proto];
                        }
                    }
                    if let Some((s, ni)) = parse_acl_addr(&toks, i, &mut doc, &mut defined_addrs) {
                        source = s;
                        i = ni;
                    }
                    if let Some((d, ni)) = parse_acl_addr(&toks, i, &mut doc, &mut defined_addrs) {
                        destination = d;
                        i = ni;
                    }
                    if i < toks.len() && (service == ["tcp"] || service == ["udp"]) {
                        let proto = service[0].clone();
                        let port = parse_asa_port_expr(&toks, i);
                        if port != "any" {
                            let svc_name =
                                PolicyDocument::sanitize_name(&format!("{proto}_{port}"));
                            if defined_svcs.insert(svc_name.clone()) {
                                doc.services.push(ServiceObject {
                                    name: svc_name.clone(),
                                    value: if proto == "udp" {
                                        ServiceValue::Udp {
                                            port,
                                            source_port: None,
                                        }
                                    } else {
                                        ServiceValue::Tcp {
                                            port,
                                            source_port: None,
                                        }
                                    },
                                    description: None,
                                });
                            }
                            service = vec![svc_name];
                        }
                    } else if service == ["icmp"] {
                        let svc_name = "icmp_any".to_string();
                        if defined_svcs.insert(svc_name.clone()) {
                            doc.services.push(ServiceObject {
                                name: svc_name.clone(),
                                value: ServiceValue::Icmp {
                                    icmp_type: None,
                                    icmp_code: None,
                                },
                                description: None,
                            });
                        }
                        service = vec![svc_name];
                    }
                } else if i < toks.len() {
                    if let Some((s, _)) = parse_acl_addr(&toks, i, &mut doc, &mut defined_addrs) {
                        source = s;
                    }
                }

                doc.security_rules.push(SecurityRule {
                    name: format!("{acl_name}_{n}"),
                    source,
                    destination,
                    service,
                    action,
                    disabled: inactive,
                    description: Some(format!("from ACL {acl_name}")),
                    tags: vec!["cisco-acl".into(), acl_name],
                    ..Default::default()
                });
            }
            "nat" if toks.len() >= 3 => {
                doc.nat_rules
                    .push(parse_cisco_twice_nat(&toks, line, doc.nat_rules.len() + 1));
            }
            _ => {}
        }
    }

    flush_cisco(
        &mut doc,
        &mut obj_network,
        &mut obj_service,
        &mut grp_network,
        &mut grp_service,
        &mut cur_iface,
        &mut defined_addrs,
    );

    // Apply `access-group <ACL> in|out interface <ZONE>` bindings to matching ACL rules.
    for (acl_name, dir, zone) in acl_bindings {
        for r in &mut doc.security_rules {
            if r.tags.iter().any(|t| t == &acl_name) {
                if dir == "in" {
                    r.from_zones = vec![zone.clone()];
                } else if dir == "out" {
                    r.to_zones = vec![zone.clone()];
                }
            }
        }
    }

    crate::builtins::materialize_builtin_services(&mut doc);
    Ok(doc)
}

fn parse_cisco_zones(toks: &[String]) -> (Vec<String>, Vec<String>) {
    if let Some(paren) = toks.iter().find(|t| t.starts_with('(') && t.ends_with(')')) {
        let zones = paren.trim_matches(|c| c == '(' || c == ')');
        let parts: Vec<_> = zones
            .split(',')
            .map(|s| {
                let s = s.trim();
                if s.eq_ignore_ascii_case("any") {
                    "any".into()
                } else {
                    PolicyDocument::sanitize_name(s)
                }
            })
            .collect();
        if parts.len() == 2 {
            return (vec![parts[0].clone()], vec![parts[1].clone()]);
        }
    }
    (vec!["any".into()], vec!["any".into()])
}

fn parse_cisco_object_nat(obj_name: &str, toks: &[String], raw_line: &str, idx: usize) -> NatRule {
    let (from_zones, to_zones) = parse_cisco_zones(toks);
    let mut nat = NatRule {
        name: format!("autonat_{obj_name}_{idx}"),
        nat_type: NatType::Source,
        from_zones: from_zones.clone(),
        to_zones: to_zones.clone(),
        source: vec![obj_name.to_string()],
        description: Some(raw_line.to_string()),
        ..Default::default()
    };

    if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("static")) {
        nat.nat_type = NatType::Static;
        if let Some(mapped) = toks.get(pos + 1) {
            if mapped.eq_ignore_ascii_case("interface") {
                nat.source_translation_interface = to_zones.first().cloned();
            } else {
                nat.translated_source = Some(PolicyDocument::sanitize_name(mapped));
            }
        }
    } else if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("dynamic")) {
        nat.nat_type = NatType::Source;
        if let Some(mapped) = toks.get(pos + 1) {
            if mapped.eq_ignore_ascii_case("interface") {
                nat.source_translation_interface = to_zones.first().cloned();
            } else {
                nat.translated_source = Some(PolicyDocument::sanitize_name(mapped));
            }
        }
    }
    nat
}

fn parse_cisco_twice_nat(toks: &[String], raw_line: &str, idx: usize) -> NatRule {
    let (from_zones, to_zones) = parse_cisco_zones(toks);
    let mut nat = NatRule {
        name: format!("nat_{idx}"),
        nat_type: NatType::Source,
        from_zones,
        to_zones: to_zones.clone(),
        description: Some(raw_line.to_string()),
        ..Default::default()
    };

    let src_pos = toks.iter().position(|t| t.eq_ignore_ascii_case("source"));
    let dst_pos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("destination"));

    let mut has_src_nat = false;
    let mut has_dst_nat = false;
    let mut src_is_static = false;

    if let Some(sp) = src_pos {
        if let Some(mode) = toks.get(sp + 1) {
            src_is_static = mode.eq_ignore_ascii_case("static");
            if let Some(orig) = toks.get(sp + 2) {
                nat.source = vec![normalize_cisco_nat_arg(orig)];
            }
            if let Some(mapped) = toks.get(sp + 3) {
                if mapped.eq_ignore_ascii_case("interface") {
                    nat.source_translation_interface = to_zones.first().cloned();
                    has_src_nat = true;
                } else {
                    nat.translated_source = Some(normalize_cisco_nat_arg(mapped));
                    has_src_nat = true;
                }
            }
        }
    }

    if let Some(dp) = dst_pos {
        if let Some(_mode) = toks.get(dp + 1) {
            if let Some(orig) = toks.get(dp + 2) {
                nat.destination = vec![normalize_cisco_nat_arg(orig)];
            }
            if let Some(mapped) = toks.get(dp + 3) {
                nat.translated_destination = Some(normalize_cisco_nat_arg(mapped));
                has_dst_nat = true;
            }
        }
    }

    nat.nat_type = match (has_src_nat, has_dst_nat, src_is_static) {
        (true, true, _) => NatType::Both,
        (false, true, _) => NatType::Destination,
        (true, false, true) => NatType::Static,
        _ => NatType::Source,
    };

    nat
}

fn normalize_cisco_nat_arg(s: &str) -> String {
    if s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("any4") {
        "any".into()
    } else {
        PolicyDocument::sanitize_name(s)
    }
}

fn parse_asa_port_expr(toks: &[String], start: usize) -> String {
    let mut i = start;
    while i < toks.len() {
        let t = toks[i].to_ascii_lowercase();
        match t.as_str() {
            "eq" => {
                if let Some(p) = toks.get(i + 1) {
                    return resolve_asa_port(p);
                }
            }
            "range" => {
                if let (Some(a), Some(b)) = (toks.get(i + 1), toks.get(i + 2)) {
                    return format!("{}-{}", resolve_asa_port(a), resolve_asa_port(b));
                }
            }
            "gt" => {
                if let Some(p) = toks.get(i + 1) {
                    if let Ok(n) = resolve_asa_port(p).parse::<u16>() {
                        return format!("{}-65535", n.saturating_add(1));
                    }
                }
            }
            "lt" => {
                if let Some(p) = toks.get(i + 1) {
                    if let Ok(n) = resolve_asa_port(p).parse::<u16>() {
                        return format!("1-{}", n.saturating_sub(1));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    "any".into()
}

fn resolve_asa_port(raw: &str) -> String {
    if let Some(num) = cisco_named_port(raw) {
        num.to_string()
    } else {
        raw.to_string()
    }
}

fn ensure_inline_addr(
    doc: &mut PolicyDocument,
    defined_addrs: &mut HashSet<String>,
    raw_name: &str,
    cidr: String,
) -> String {
    let name = PolicyDocument::sanitize_name(raw_name);
    if defined_addrs.insert(name.clone()) {
        doc.addresses.push(AddressObject {
            name: name.clone(),
            value: AddressValue::IpNetmask { value: cidr },
            ..Default::default()
        });
    }
    name
}

fn flush_cisco(
    doc: &mut PolicyDocument,
    obj_network: &mut Option<AddressObject>,
    obj_service: &mut Option<ServiceObject>,
    grp_network: &mut Option<AddressGroup>,
    grp_service: &mut Option<ServiceGroup>,
    cur_iface: &mut Option<NetworkInterface>,
    defined_addrs: &mut HashSet<String>,
) {
    if let Some(a) = obj_network.take() {
        if defined_addrs.insert(a.name.clone()) {
            doc.addresses.push(a);
        } else if a.value != (AddressValue::IpNetmask { value: "0.0.0.0/0".into() }) {
            if let Some(existing) = doc.addresses.iter_mut().find(|x| x.name == a.name) {
                existing.value = a.value;
            }
        }
    }
    if let Some(s) = obj_service.take() {
        if !doc.services.iter().any(|x| x.name == s.name) {
            doc.services.push(s);
        }
    }
    if let Some(g) = grp_network.take() {
        if !doc.address_groups.iter().any(|x| x.name == g.name) {
            doc.address_groups.push(g);
        }
    }
    if let Some(g) = grp_service.take() {
        if !doc.service_groups.iter().any(|x| x.name == g.name) {
            doc.service_groups.push(g);
        }
    }
    if let Some(i) = cur_iface.take() {
        doc.interfaces.push(i);
    }
}

fn parse_acl_addr(
    toks: &[String],
    i: usize,
    doc: &mut PolicyDocument,
    defined_addrs: &mut HashSet<String>,
) -> Option<(Vec<String>, usize)> {
    if i >= toks.len() {
        return None;
    }
    let t = toks[i].to_ascii_lowercase();
    match t.as_str() {
        "any" | "any4" | "any6" => Some((vec!["any".into()], i + 1)),
        "host" if i + 1 < toks.len() => {
            let host = &toks[i + 1];
            let n = ensure_inline_addr(
                doc,
                defined_addrs,
                &format!("host_{host}"),
                normalize_cidr(host, None),
            );
            Some((vec![n], i + 2))
        }
        "object" | "object-group" if i + 1 < toks.len() => Some((
            vec![PolicyDocument::sanitize_name(&toks[i + 1])],
            i + 2,
        )),
        _ if t.contains('.') => {
            if i + 1 < toks.len() {
                let cidr = normalize_cidr(&toks[i], Some(&toks[i + 1]));
                let n = ensure_inline_addr(
                    doc,
                    defined_addrs,
                    &format!("net_{}", cidr.replace(['.', '/'], "_")),
                    cidr,
                );
                Some((vec![n], i + 2))
            } else {
                Some((vec![PolicyDocument::sanitize_name(&toks[i])], i + 1))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asa_cidr_autonat_twicenat_and_access_group() {
        let sample = r#"
ASA Version 9.12(4)
hostname fw1
interface GigabitEthernet0/0
 nameif outside
 ip address 203.0.113.2 255.255.255.252
interface GigabitEthernet0/1
 nameif inside
 ip address 10.0.0.1 255.255.255.0
object network USERS
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network WEB
 host 10.1.1.10
access-list OUTSIDE_IN extended permit tcp any host 10.1.1.10 eq www
access-list OUTSIDE_IN extended deny ip any any inactive
access-group OUTSIDE_IN in interface outside
nat (inside,outside) source static USERS USERS destination static WEB WEB
route outside 0.0.0.0 0.0.0.0 203.0.113.1
"#;
        let doc = parse_cisco(sample).unwrap();
        assert_eq!(doc.interfaces.len(), 2);
        assert_eq!(doc.zones.len(), 2);
        assert_eq!(doc.static_routes.len(), 1);
        assert_eq!(
            doc.addresses[0].value,
            AddressValue::IpNetmask {
                value: "10.0.0.0/24".into()
            }
        );
        // inline host 10.1.1.10 was auto-created
        assert!(doc.addresses.iter().any(|a| a.name == "host_10.1.1.10"));
        assert_eq!(doc.security_rules[0].from_zones, vec!["outside"]);
        assert!(doc.security_rules[1].disabled);
        assert_eq!(doc.nat_rules.len(), 2);
        assert_eq!(
            doc.nat_rules[0].source_translation_interface.as_deref(),
            Some("outside")
        );
        assert_eq!(doc.nat_rules[1].nat_type, NatType::Both);
    }
}
