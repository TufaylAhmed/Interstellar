//! PAN-OS `running-config.xml` / Panorama XML AND `set`-command reader -> IR.

use crate::util::{tokenize, unquote};
use anyhow::{Context, Result};
use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{
    AddressGroup, AddressObject, AddressValue, IkeGateway, IpsecTunnel, NatRule, NatType,
    PolicyDocument, RuleAction, SecurityProfileGroup, SecurityRule, SecurityZone, ServiceGroup,
    ServiceObject, ServiceValue, StaticRoute, Vendor,
};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use std::collections::BTreeMap;

pub fn parse_panos(text: &str) -> Result<PolicyDocument> {
    if text.trim_start().starts_with('<') {
        parse_panos_xml(text)
    } else {
        parse_panos_set(text)
    }
}

fn parse_panos_xml(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Panos);
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut stack: Vec<String> = Vec::new();
    let mut entry_stack: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    let mut text_buf = String::new();
    let mut members: Vec<String> = Vec::new();
    let mut in_member = false;
    let mut in_list_tag: Option<String> = None;

    // Address staging
    let mut addr_ip: Option<String> = None;
    let mut addr_fqdn: Option<String> = None;
    let mut addr_from: Option<String> = None;
    let mut addr_to: Option<String> = None;
    let mut addr_wild: Option<String> = None;
    let mut addr_desc: Option<String> = None;

    // Service staging
    let mut svc_proto: Option<String> = None;
    let mut svc_port: Option<String> = None;
    let mut svc_sport: Option<String> = None;
    let mut svc_desc: Option<String> = None;

    // Rule staging
    let mut rule_from: Vec<String> = Vec::new();
    let mut rule_to: Vec<String> = Vec::new();
    let mut rule_src: Vec<String> = Vec::new();
    let mut rule_dst: Vec<String> = Vec::new();
    let mut rule_app: Vec<String> = Vec::new();
    let mut rule_svc: Vec<String> = Vec::new();
    let mut rule_users: Vec<String> = Vec::new();
    let mut rule_action: Option<String> = None;
    let mut rule_disabled = false;
    let mut rule_log_start = false;
    let mut rule_log_end = true;
    let mut rule_neg_src = false;
    let mut rule_neg_dst = false;
    let mut rule_desc: Option<String> = None;
    let mut rule_profile_group: Option<String> = None;
    let mut rule_profiles: BTreeMap<String, String> = BTreeMap::new();

    // NAT staging
    let mut nat_from: Vec<String> = Vec::new();
    let mut nat_to: Vec<String> = Vec::new();
    let mut nat_src: Vec<String> = Vec::new();
    let mut nat_dst: Vec<String> = Vec::new();
    let mut nat_svc: Vec<String> = Vec::new();
    let mut nat_tsrc: Option<String> = None;
    let mut nat_tsrc_if: Option<String> = None;
    let mut nat_tdst: Option<String> = None;
    let mut nat_tport: Option<String> = None;
    let mut nat_disabled = false;
    let mut nat_desc: Option<String> = None;

    // Zone / VPN / profiles / static routes
    let mut zone_ifs: Vec<String> = Vec::new();
    let mut ike_peer: Option<String> = None;
    let mut ipsec_gw: Option<String> = None;
    let mut pgrp: BTreeMap<String, String> = BTreeMap::new();
    let mut route_dst: Option<String> = None;
    let mut route_gw: Option<String> = None;
    let mut route_if: Option<String> = None;
    let mut route_metric: Option<u32> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let attrs: BTreeMap<String, String> = e
                    .attributes()
                    .flatten()
                    .map(|a| {
                        let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
                        let v = String::from_utf8_lossy(&a.value).into_owned();
                        (k, v)
                    })
                    .collect();
                if name == "entry" {
                    entry_stack.push(attrs.get("name").cloned().unwrap_or_default());
                    let parent = stack.last().map(|s| s.as_str()).unwrap_or("");
                    match parent {
                        "address" => {
                            addr_ip = None;
                            addr_fqdn = None;
                            addr_from = None;
                            addr_to = None;
                            addr_wild = None;
                            addr_desc = None;
                        }
                        "service" => {
                            svc_proto = None;
                            svc_port = None;
                            svc_sport = None;
                            svc_desc = None;
                        }
                        "address-group" | "service-group" => {
                            members.clear();
                        }
                        "zone" => {
                            zone_ifs.clear();
                        }
                        "rules" => {
                            let gp = stack
                                .get(stack.len().saturating_sub(2))
                                .map(|s| s.as_str())
                                .unwrap_or("");
                            if gp == "nat" {
                                nat_from.clear();
                                nat_to.clear();
                                nat_src.clear();
                                nat_dst.clear();
                                nat_svc.clear();
                                nat_tsrc = None;
                                nat_tsrc_if = None;
                                nat_tdst = None;
                                nat_tport = None;
                                nat_disabled = false;
                                nat_desc = None;
                            } else if gp == "security" || gp == "default-security-rules" {
                                rule_from.clear();
                                rule_to.clear();
                                rule_src.clear();
                                rule_dst.clear();
                                rule_app.clear();
                                rule_svc.clear();
                                rule_users.clear();
                                rule_action = None;
                                rule_disabled = false;
                                rule_log_start = false;
                                rule_log_end = true;
                                rule_neg_src = false;
                                rule_neg_dst = false;
                                rule_desc = None;
                                rule_profile_group = None;
                                rule_profiles.clear();
                            }
                        }
                        "gateway" | "ike-gateway" => {
                            ike_peer = None;
                        }
                        "tunnel" | "ipsec-tunnel" => {
                            ipsec_gw = None;
                        }
                        "profile-group" => {
                            pgrp.clear();
                        }
                        "static-route" => {
                            route_dst = None;
                            route_gw = None;
                            route_if = None;
                            route_metric = None;
                        }
                        _ => {}
                    }
                }
                if name == "member" {
                    in_member = true;
                    text_buf.clear();
                } else if matches!(name.as_str(), "tcp" | "udp")
                    && stack.iter().any(|s| s == "protocol" || s == "service")
                {
                    svc_proto = Some(name.clone());
                } else if (name == "destination" && stack.iter().any(|s| s == "static-route"))
                    || matches!(
                        name.as_str(),
                        "ip-netmask"
                            | "fqdn"
                            | "ip-range"
                            | "ip-wildcard"
                            | "description"
                            | "port"
                            | "source-port"
                            | "action"
                            | "disabled"
                            | "log-start"
                            | "log-end"
                            | "negate-source"
                            | "negate-destination"
                            | "translated-address"
                            | "translated-port"
                            | "interface"
                            | "ip"
                            | "ip-address"
                            | "metric"
                            | "gateway"
                            | "virus"
                            | "spyware"
                            | "vulnerability"
                            | "url-filtering"
                            | "file-blocking"
                            | "wildfire-analysis"
                            | "hostname"
                    )
                {
                    text_buf.clear();
                    in_list_tag = Some(name.clone());
                }
                if name == "config" {
                    if let Some(v) = attrs.get("version") {
                        doc.source_version = Some(v.clone());
                    }
                }
                stack.push(name);
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "member" && in_member {
                    let m = text_buf.trim().to_string();
                    if !m.is_empty() {
                        let parent = stack.get(stack.len().saturating_sub(2)).map(|s| s.as_str());
                        let in_nat = is_rule_kind(&stack, &["nat"]);
                        let in_sec = is_rule_kind(&stack, &["security", "default-security-rules"]);
                        match parent {
                            Some("from") => {
                                if in_nat {
                                    nat_from.push(m);
                                } else {
                                    rule_from.push(m);
                                }
                            }
                            Some("to") => {
                                if in_nat {
                                    nat_to.push(m);
                                } else {
                                    rule_to.push(m);
                                }
                            }
                            Some("source") => {
                                if in_nat {
                                    nat_src.push(m);
                                } else {
                                    rule_src.push(m);
                                }
                            }
                            Some("destination") => {
                                if in_nat {
                                    nat_dst.push(m);
                                } else {
                                    rule_dst.push(m);
                                }
                            }
                            Some("service") => {
                                if in_nat {
                                    nat_svc.push(m);
                                } else {
                                    rule_svc.push(m);
                                }
                            }
                            Some("application") => rule_app.push(m),
                            Some("source-user") => rule_users.push(m),
                            Some("group") if stack.iter().any(|s| s == "profile-setting") => {
                                rule_profile_group = Some(PolicyDocument::sanitize_name(&m));
                            }
                            Some("translated-address") => {
                                if stack.iter().any(|s| s == "source-translation") {
                                    nat_tsrc = Some(m);
                                } else if stack.iter().any(|s| s == "destination-translation") {
                                    nat_tdst = Some(m);
                                } else {
                                    members.push(m);
                                }
                            }
                            Some("layer3") | Some("layer2") | Some("tap")
                                if stack.iter().any(|s| s == "zone") =>
                            {
                                zone_ifs.push(PolicyDocument::sanitize_name(&m));
                            }
                            Some("static") | Some("members") | Some("address-group")
                            | Some("service-group") => members.push(m),
                            Some("virus") | Some("spyware") | Some("vulnerability")
                            | Some("url-filtering") | Some("file-blocking")
                            | Some("wildfire-analysis") => {
                                let key = parent.unwrap_or("").to_string();
                                if in_sec {
                                    rule_profiles.insert(key, m);
                                } else {
                                    pgrp.insert(key, m);
                                }
                            }
                            Some("ike-gateway") => ipsec_gw = Some(m),
                            _ => {}
                        }
                    }
                    in_member = false;
                }

                if let Some(tag) = in_list_tag.clone() {
                    if name == tag {
                        let val = text_buf.trim().to_string();
                        let in_nat = is_rule_kind(&stack, &["nat"]);
                        let in_rules = in_nat
                            || is_rule_kind(&stack, &["security", "default-security-rules"]);
                        match tag.as_str() {
                            "hostname" if doc.source_name.is_none() && !val.is_empty() => {
                                doc.source_name = Some(val);
                            }
                            "ip-netmask" => addr_ip = Some(val),
                            "fqdn" => addr_fqdn = Some(val),
                            "ip-wildcard" => addr_wild = Some(val),
                            "ip-range" => {
                                if let Some((a, b)) = val.split_once('-') {
                                    addr_from = Some(a.trim().to_string());
                                    addr_to = Some(b.trim().to_string());
                                }
                            }
                            "description" => {
                                if stack.iter().any(|s| s == "service") {
                                    svc_desc = Some(val);
                                } else if in_rules && in_nat {
                                    nat_desc = Some(val);
                                } else if in_rules {
                                    rule_desc = Some(val);
                                } else if stack.iter().any(|s| s == "address") {
                                    addr_desc = Some(val);
                                }
                            }
                            "protocol" => svc_proto = Some(val),
                            "port" => svc_port = Some(val),
                            "source-port" => svc_sport = Some(val),
                            "action" => rule_action = Some(val),
                            "disabled" => {
                                let d = val.eq_ignore_ascii_case("yes");
                                if in_nat {
                                    nat_disabled = d;
                                } else {
                                    rule_disabled = d;
                                }
                            }
                            "log-start" => rule_log_start = val.eq_ignore_ascii_case("yes"),
                            "log-end" => rule_log_end = val.eq_ignore_ascii_case("yes"),
                            "negate-source" => rule_neg_src = val.eq_ignore_ascii_case("yes"),
                            "negate-destination" => rule_neg_dst = val.eq_ignore_ascii_case("yes"),
                            "translated-address" => {
                                if stack.iter().any(|s| s == "source-translation") {
                                    nat_tsrc = Some(val);
                                } else if stack.iter().any(|s| s == "destination-translation") {
                                    nat_tdst = Some(val);
                                }
                            }
                            "translated-port" => {
                                if stack.iter().any(|s| s == "destination-translation") {
                                    nat_tport = Some(val);
                                }
                            }
                            "interface" => {
                                if stack.iter().any(|s| s == "source-translation") {
                                    nat_tsrc_if = Some(PolicyDocument::sanitize_name(&val));
                                } else if stack.iter().any(|s| s == "static-route") {
                                    route_if = Some(PolicyDocument::sanitize_name(&val));
                                }
                            }
                            "destination" if stack.iter().any(|s| s == "static-route") => {
                                route_dst = Some(normalize_cidr(&val, None));
                            }
                            "ip-address" if stack.iter().any(|s| s == "static-route") => {
                                route_gw = Some(val);
                            }
                            "metric" if stack.iter().any(|s| s == "static-route") => {
                                route_metric = val.parse::<u32>().ok();
                            }
                            "ip" => ike_peer = Some(val),
                            "gateway" => ipsec_gw = Some(val),
                            _ => {}
                        }
                        in_list_tag = None;
                    }
                }

                if name == "entry" {
                    let current_entry = entry_stack.pop().unwrap_or_default();
                    let in_nat = is_rule_kind(&stack, &["nat"]);
                    let parent_idx = stack.len().saturating_sub(2);
                    let parent = stack.get(parent_idx).map(|s| s.as_str()).unwrap_or("");
                    let grandparent = stack
                        .get(stack.len().saturating_sub(3))
                        .map(|s| s.as_str())
                        .unwrap_or("");

                    if !current_entry.is_empty() {
                        if parent == "address" {
                            let value = if let Some(fqdn) = addr_fqdn.take() {
                                AddressValue::Fqdn { value: fqdn }
                            } else if let (Some(from), Some(to)) = (addr_from.take(), addr_to.take())
                            {
                                AddressValue::IpRange { from, to }
                            } else if let Some(w) = addr_wild.take() {
                                let (ip, mask) = w.split_once('/').unwrap_or((&w, "255.255.255.255"));
                                AddressValue::IpWildcard {
                                    ip: ip.to_string(),
                                    mask: mask.to_string(),
                                }
                            } else {
                                AddressValue::IpNetmask {
                                    value: normalize_cidr(
                                        &addr_ip.take().unwrap_or_else(|| "0.0.0.0/0".into()),
                                        None,
                                    ),
                                }
                            };
                            doc.addresses.push(AddressObject {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                value,
                                description: addr_desc.take(),
                                tags: vec![],
                                associated_interface: None,
                            });
                        } else if parent == "address-group" && !in_nat {
                            doc.address_groups.push(AddressGroup {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                members: std::mem::take(&mut members),
                                description: None,
                            });
                        } else if parent == "service" {
                            let proto = svc_proto.take().unwrap_or_else(|| "tcp".into());
                            let port = svc_port.take().unwrap_or_else(|| "any".into());
                            let source_port = svc_sport.take();
                            let value = match proto.as_str() {
                                "udp" => ServiceValue::Udp { port, source_port },
                                _ => ServiceValue::Tcp { port, source_port },
                            };
                            doc.services.push(ServiceObject {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                value,
                                description: svc_desc.take(),
                            });
                        } else if parent == "service-group" {
                            doc.service_groups.push(ServiceGroup {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                members: std::mem::take(&mut members),
                                description: None,
                            });
                        } else if parent == "zone" {
                            doc.zones.push(SecurityZone {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                interfaces: std::mem::take(&mut zone_ifs),
                                description: None,
                            });
                        } else if parent == "rules" && grandparent == "nat" {
                            let has_src = nat_tsrc.is_some() || nat_tsrc_if.is_some();
                            let has_dst = nat_tdst.is_some();
                            let nat_type = match (has_src, has_dst) {
                                (true, true) => NatType::Both,
                                (false, true) => NatType::Destination,
                                _ => NatType::Source,
                            };
                            doc.nat_rules.push(NatRule {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                nat_type,
                                from_zones: nonempty(std::mem::take(&mut nat_from)),
                                to_zones: nonempty(std::mem::take(&mut nat_to)),
                                source: nonempty(std::mem::take(&mut nat_src)),
                                destination: nonempty(std::mem::take(&mut nat_dst)),
                                service: nonempty(std::mem::take(&mut nat_svc)),
                                translated_source: nat_tsrc.take(),
                                source_translation_interface: nat_tsrc_if.take(),
                                translated_destination: nat_tdst.take(),
                                translated_port: nat_tport.take(),
                                disabled: nat_disabled,
                                description: nat_desc.take(),
                                ..Default::default()
                            });
                        } else if parent == "rules"
                            && (grandparent == "security" || grandparent == "default-security-rules")
                        {
                            let action = match rule_action
                                .take()
                                .unwrap_or_else(|| "allow".into())
                                .to_ascii_lowercase()
                                .as_str()
                            {
                                "deny" => RuleAction::Deny,
                                "drop" => RuleAction::Drop,
                                "reset-client" => RuleAction::ResetClient,
                                "reset-server" => RuleAction::ResetServer,
                                "reset-both" => RuleAction::ResetBoth,
                                _ => RuleAction::Allow,
                            };
                            doc.security_rules.push(SecurityRule {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                from_zones: nonempty(std::mem::take(&mut rule_from)),
                                to_zones: nonempty(std::mem::take(&mut rule_to)),
                                source: nonempty(std::mem::take(&mut rule_src)),
                                destination: nonempty(std::mem::take(&mut rule_dst)),
                                application: nonempty(std::mem::take(&mut rule_app)),
                                service: nonempty(std::mem::take(&mut rule_svc)),
                                action,
                                disabled: rule_disabled,
                                log_start: rule_log_start,
                                log_end: rule_log_end,
                                description: rule_desc.take(),
                                profile_group: rule_profile_group.take(),
                                profiles: std::mem::take(&mut rule_profiles),
                                source_negate: rule_neg_src,
                                destination_negate: rule_neg_dst,
                                source_users: std::mem::take(&mut rule_users),
                                ..Default::default()
                            });
                        } else if parent == "gateway" || parent == "ike-gateway" {
                            doc.ike_gateways.push(IkeGateway {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                peer_ip: ike_peer.take().unwrap_or_else(|| "0.0.0.0".into()),
                                local_ip: None,
                                pre_shared_key: None,
                                ike_version: "ikev2".into(),
                            });
                        } else if parent == "tunnel" || parent == "ipsec-tunnel" {
                            doc.ipsec_tunnels.push(IpsecTunnel {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                ike_gateway: ipsec_gw
                                    .take()
                                    .map(|s| PolicyDocument::sanitize_name(&s))
                                    .unwrap_or_default(),
                                tunnel_interface: None,
                                proxy_ids: vec![],
                            });
                        } else if parent == "profile-group" {
                            doc.profile_groups.push(SecurityProfileGroup {
                                name: PolicyDocument::sanitize_name(&current_entry),
                                virus: pgrp.remove("virus"),
                                spyware: pgrp.remove("spyware"),
                                vulnerability: pgrp.remove("vulnerability"),
                                url_filtering: pgrp.remove("url-filtering"),
                                file_blocking: pgrp.remove("file-blocking"),
                                wildfire: pgrp.remove("wildfire-analysis"),
                            });
                        } else if parent == "static-route" {
                            if let Some(dst) = route_dst.take() {
                                doc.static_routes.push(StaticRoute {
                                    name: Some(PolicyDocument::sanitize_name(&current_entry)),
                                    destination: dst,
                                    gateway: route_gw.take(),
                                    interface: route_if.take(),
                                    distance: route_metric.take(),
                                    description: None,
                                });
                            }
                        }
                    }
                }

                if stack.last().map(|s| s.as_str()) == Some(name.as_str()) {
                    stack.pop();
                } else if let Some(pos) = stack.iter().rposition(|s| s == &name) {
                    stack.truncate(pos);
                }
            }
            Ok(Event::Text(t)) => {
                let t = t
                    .unescape()
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| String::from_utf8_lossy(t.as_ref()).into_owned());
                if in_member || in_list_tag.is_some() {
                    text_buf.push_str(&t);
                }
            }
            Ok(Event::Empty(e)) => {
                // Handle self-closing `<entry name="..."/>` (e.g. `<ike-gateway><entry name="gw"/></ike-gateway>`)
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "entry" {
                    let parent = stack.last().map(|s| s.as_str()).unwrap_or("");
                    if parent == "ike-gateway" {
                        for a in e.attributes().flatten() {
                            if a.key.as_ref() == b"name" {
                                ipsec_gw = Some(String::from_utf8_lossy(&a.value).into_owned());
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(e).context("panos xml"),
            _ => {}
        }
        buf.clear();
    }

    crate::builtins::materialize_builtin_services(&mut doc);
    doc.normalize_names(63);
    Ok(doc)
}

fn is_rule_kind(stack: &[String], kinds: &[&str]) -> bool {
    stack
        .iter()
        .rposition(|s| s == "rules")
        .and_then(|pos| pos.checked_sub(1).and_then(|p| stack.get(p)))
        .is_some_and(|gp| kinds.contains(&gp.as_str()))
}

/// Flatten PAN-OS CLI curly-brace configs (`policy { panorama { address { ... } } }`)
/// into canonical `set ...` lines so `parse_panos_set` handles both formats identically.
fn flatten_panos_braces(text: &str) -> String {
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim().trim_end_matches(';').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if trimmed == "}" {
            stack.pop();
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix('{') {
            let toks = tokenize(prefix.trim());
            stack.push(toks.join(" "));
            continue;
        }
        if let (Some(lb), Some(rb)) = (trimmed.find('['), trimmed.rfind(']')) {
            if lb < rb {
                let key = trimmed[..lb].trim();
                for item in tokenize(&trimmed[lb + 1..rb]) {
                    let mut line = String::from("set ");
                    for s in &stack {
                        if !s.is_empty() {
                            line.push_str(s);
                            line.push(' ');
                        }
                    }
                    if !key.is_empty() {
                        line.push_str(key);
                        line.push(' ');
                    }
                    line.push_str(&item);
                    out.push(line);
                }
                continue;
            }
        }
        let mut line = String::from("set ");
        for s in &stack {
            if !s.is_empty() {
                line.push_str(s);
                line.push(' ');
            }
        }
        line.push_str(trimmed);
        out.push(line);
    }
    out.join("\n")
}

/// Parse PAN-OS / Panorama `set` and CLI brace-hierarchy configuration lines.
fn parse_panos_set(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Panos);
    let expanded;
    let lines_src: &str = if !text.lines().any(|l| l.trim_start().starts_with("set "))
        && text.contains('{')
    {
        expanded = flatten_panos_braces(text);
        &expanded
    } else {
        text
    };
    for raw in lines_src.lines() {
        let line = raw.trim().trim_end_matches(';').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks = tokenize(line);
        if toks.len() < 4 || toks[0] != "set" {
            continue;
        }

        // Normalize hierarchy prefixes: `policy`, `panorama`, `config`, `shared`,
        // `vsys <name>`, `device-group <name>`, `devices <name>`, `pre-rulebase`,
        // `post-rulebase`, `rulebase`.
        let mut idx = 1usize;
        while idx < toks.len() {
            match toks[idx].as_str() {
                "policy" | "panorama" | "config" | "shared" | "pre-rulebase"
                | "post-rulebase" | "rulebase" => idx += 1,
                "vsys" | "device-group" | "devices" | "entry" => {
                    if idx + 1 < toks.len() {
                        idx += 2;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }

        let rest = &toks[idx..];
        if rest.is_empty() {
            continue;
        }

        match rest[0].as_str() {
            "address" if rest.len() >= 4 => {
                let name = PolicyDocument::sanitize_name(&unquote(&rest[1]));
                let pos = doc.addresses.iter().position(|a| a.name == name);
                let addr = if let Some(p) = pos {
                    &mut doc.addresses[p]
                } else {
                    doc.addresses.push(AddressObject {
                        name,
                        ..Default::default()
                    });
                    doc.addresses.last_mut().unwrap()
                };
                match rest[2].as_str() {
                    "ip-netmask" => {
                        addr.value = AddressValue::IpNetmask {
                            value: normalize_cidr(&rest[3], None),
                        };
                    }
                    "fqdn" => {
                        addr.value = AddressValue::Fqdn {
                            value: unquote(&rest[3]),
                        };
                    }
                    "ip-range" => {
                        if let Some((a, b)) = rest[3].split_once('-') {
                            addr.value = AddressValue::IpRange {
                                from: a.to_string(),
                                to: b.to_string(),
                            };
                        }
                    }
                    "description" => addr.description = Some(rest[3..].join(" ")),
                    _ => {}
                }
            }
            "address-group" if rest.len() >= 4 && rest[2] == "static" => {
                let gname = PolicyDocument::sanitize_name(&unquote(&rest[1]));
                let member = PolicyDocument::sanitize_name(&unquote(&rest[3]));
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
            "service" if rest.len() >= 6 && rest[2] == "protocol" => {
                let name = PolicyDocument::sanitize_name(&unquote(&rest[1]));
                let proto = rest[3].as_str();
                if rest[4] == "port" {
                    let port = unquote(&rest[5]);
                    let val = match proto {
                        "udp" => ServiceValue::Udp {
                            port,
                            source_port: None,
                        },
                        _ => ServiceValue::Tcp {
                            port,
                            source_port: None,
                        },
                    };
                    if let Some(existing) = doc.services.iter_mut().find(|s| s.name == name) {
                        existing.value = val;
                    } else {
                        doc.services.push(ServiceObject {
                            name,
                            value: val,
                            description: None,
                        });
                    }
                }
            }
            "security" if rest.len() >= 5 && rest[1] == "rules" => {
                let rname = PolicyDocument::sanitize_name(&unquote(&rest[2]));
                if !doc.security_rules.iter().any(|r| r.name == rname) {
                    doc.security_rules.push(SecurityRule {
                        name: rname.clone(),
                        action: RuleAction::Allow,
                        ..Default::default()
                    });
                }
                let r = doc
                    .security_rules
                    .iter_mut()
                    .find(|r| r.name == rname)
                    .unwrap();
                let vals: Vec<String> = rest[4..]
                    .iter()
                    .map(|v| PolicyDocument::sanitize_name(&unquote(v)))
                    .collect();
                match rest[3].as_str() {
                    "from" => set_or_extend(&mut r.from_zones, vals),
                    "to" => set_or_extend(&mut r.to_zones, vals),
                    "source" => set_or_extend(&mut r.source, vals),
                    "destination" => set_or_extend(&mut r.destination, vals),
                    "application" => set_or_extend(&mut r.application, vals),
                    "service" => set_or_extend(&mut r.service, vals),
                    "action" => {
                        if let Some(a) = rest.get(4) {
                            r.action = match a.to_ascii_lowercase().as_str() {
                                "deny" => RuleAction::Deny,
                                "drop" => RuleAction::Drop,
                                "reset-client" => RuleAction::ResetClient,
                                "reset-server" => RuleAction::ResetServer,
                                "reset-both" => RuleAction::ResetBoth,
                                _ => RuleAction::Allow,
                            };
                        }
                    }
                    "disabled" => {
                        r.disabled = rest.get(4).is_some_and(|v| v.eq_ignore_ascii_case("yes"));
                    }
                    _ => {}
                }
            }
            "nat" if rest.len() >= 5 && rest[1] == "rules" => {
                let nname = PolicyDocument::sanitize_name(&unquote(&rest[2]));
                if !doc.nat_rules.iter().any(|n| n.name == nname) {
                    doc.nat_rules.push(NatRule {
                        name: nname.clone(),
                        ..Default::default()
                    });
                }
                let n = doc.nat_rules.iter_mut().find(|n| n.name == nname).unwrap();
                let vals: Vec<String> = rest[4..]
                    .iter()
                    .map(|v| PolicyDocument::sanitize_name(&unquote(v)))
                    .collect();
                match rest[3].as_str() {
                    "from" => set_or_extend(&mut n.from_zones, vals),
                    "to" => set_or_extend(&mut n.to_zones, vals),
                    "source" => set_or_extend(&mut n.source, vals),
                    "destination" => set_or_extend(&mut n.destination, vals),
                    "destination-translation" => {
                        n.nat_type = if n.translated_source.is_some() {
                            NatType::Both
                        } else {
                            NatType::Destination
                        };
                        if rest.get(4).map(|s| s.as_str()) == Some("translated-address") {
                            n.translated_destination =
                                rest.get(5).map(|v| PolicyDocument::sanitize_name(&unquote(v)));
                        }
                    }
                    "source-translation" => {
                        if n.translated_destination.is_some() {
                            n.nat_type = NatType::Both;
                        }
                        if let Some(pos) = rest.iter().position(|t| t == "translated-address") {
                            n.translated_source = rest
                                .get(pos + 1)
                                .map(|v| PolicyDocument::sanitize_name(&unquote(v)));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    crate::builtins::materialize_builtin_services(&mut doc);
    doc.normalize_names(63);
    Ok(doc)
}

fn set_or_extend(target: &mut Vec<String>, vals: Vec<String>) {
    if vals.is_empty() {
        return;
    }
    if *target == ["any".to_string()] {
        *target = vals;
    } else {
        for v in vals {
            if !target.contains(&v) {
                target.push(v);
            }
        }
    }
}

fn nonempty(v: Vec<String>) -> Vec<String> {
    if v.is_empty() {
        vec!["any".into()]
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_panorama_pre_rulebase_and_set_format() {
        let xml = r#"<?xml version="1.0"?>
<config version="11.0.0">
  <devices>
    <entry name="localhost.localdomain">
      <device-group>
        <entry name="DG1">
          <pre-rulebase>
            <security>
              <rules>
                <entry name="allow-web">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>any</member></source>
                  <destination><member>any</member></destination>
                  <application><member>web-browsing</member></application>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                  <profile-setting><group><member>strict-pg</member></group></profile-setting>
                </entry>
              </rules>
            </security>
          </pre-rulebase>
        </entry>
      </device-group>
    </entry>
  </devices>
</config>"#;
        let doc = parse_panos(xml).unwrap();
        assert_eq!(doc.security_rules.len(), 1);
        assert_eq!(doc.security_rules[0].name, "allow-web");
        assert_eq!(
            doc.security_rules[0].profile_group.as_deref(),
            Some("strict-pg")
        );

        let set_cfg = r#"
set device-group DG1 address WEB ip-netmask 10.1.1.10/32
set device-group DG1 pre-rulebase security rules R1 from trust
set device-group DG1 pre-rulebase security rules R1 to untrust
set device-group DG1 pre-rulebase security rules R1 action allow
"#;
        let doc2 = parse_panos(set_cfg).unwrap();
        assert_eq!(doc2.addresses.len(), 1);
        assert_eq!(doc2.security_rules.len(), 1);
    }
}
