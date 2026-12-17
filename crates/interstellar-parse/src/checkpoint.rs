//! Check Point parser — R80+/R81 JSON Management API exports (including paginated arrays
//! with `objects-dictionary` UID resolution and `access-section`) and Gaia clish `set`/`add` text.

use crate::util::{tokenize, unquote};
use anyhow::{Context, Result};
use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{
    AddressGroup, AddressObject, AddressValue, NatRule, NatType, NetworkInterface, PolicyDocument,
    RuleAction, SecurityRule, SecurityZone, ServiceGroup, ServiceObject, ServiceValue, StaticRoute,
    Vendor,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub fn parse_checkpoint(text: &str) -> Result<PolicyDocument> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_checkpoint_json(trimmed)
    } else {
        parse_checkpoint_set(text)
    }
}

fn parse_checkpoint_json(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Checkpoint);
    let v: Value = serde_json::from_str(text).context("checkpoint JSON")?;
    let mut uid_map: HashMap<String, String> = HashMap::new();
    collect_uid_map(&v, &mut uid_map);

    let mut seen_uids: HashSet<String> = HashSet::new();
    ingest_json_value(&mut doc, &v, &mut seen_uids, &uid_map);
    crate::builtins::materialize_builtin_services(&mut doc);
    doc.normalize_names(63);
    Ok(doc)
}

fn collect_uid_map(v: &Value, uid_map: &mut HashMap<String, String>) {
    match v {
        Value::Array(arr) => {
            for item in arr {
                collect_uid_map(item, uid_map);
            }
        }
        Value::Object(map) => {
            if let (Some(uid), Some(name)) = (
                map.get("uid").and_then(|x| x.as_str()),
                map.get("name").and_then(|x| x.as_str()),
            ) {
                let t = map
                    .get("type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let resolved = if t == "cpmianyobject" || name.eq_ignore_ascii_case("any") {
                    "any".to_string()
                } else {
                    name.to_string()
                };
                uid_map.insert(uid.to_string(), resolved);
            }
            for child in map.values() {
                if child.is_array() || child.is_object() {
                    collect_uid_map(child, uid_map);
                }
            }
        }
        _ => {}
    }
}

fn ingest_json_value(
    doc: &mut PolicyDocument,
    v: &Value,
    seen_uids: &mut HashSet<String>,
    uid_map: &HashMap<String, String>,
) {
    match v {
        Value::Array(items) => {
            for item in items {
                ingest_json_value(doc, item, seen_uids, uid_map);
            }
        }
        Value::Object(map) => {
            if let Some(objects) = map.get("objects").and_then(|x| x.as_array()) {
                for o in objects {
                    ingest_object(doc, o, seen_uids, uid_map);
                }
            }
            if let Some(dict) = map.get("objects-dictionary").and_then(|x| x.as_array()) {
                for o in dict {
                    ingest_object(doc, o, seen_uids, uid_map);
                }
            }
            if let Some(rulebase) = map.get("rulebase").and_then(|x| x.as_array()) {
                ingest_rulebase_array(doc, rulebase, seen_uids, uid_map);
            }
            if let Some(rules) = map.get("rules").and_then(|x| x.as_array()) {
                ingest_rulebase_array(doc, rules, seen_uids, uid_map);
            }

            if map.contains_key("type") || map.contains_key("uid") {
                let t = map
                    .get("type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if t.contains("access-rule") || t == "rule" {
                    ingest_rule(doc, v, doc.security_rules.len() + 1, uid_map);
                } else if t.contains("nat-rule") {
                    ingest_nat_rule(doc, v, doc.nat_rules.len() + 1, uid_map);
                } else if !t.is_empty() {
                    ingest_object(doc, v, seen_uids, uid_map);
                }
            }

            for (k, child) in map {
                if matches!(
                    k.as_str(),
                    "objects" | "objects-dictionary" | "rulebase" | "rules"
                ) {
                    continue;
                }
                if child.is_array() || child.is_object() {
                    ingest_json_value(doc, child, seen_uids, uid_map);
                }
            }
        }
        _ => {}
    }
}

fn ingest_rulebase_array(
    doc: &mut PolicyDocument,
    items: &[Value],
    seen_uids: &mut HashSet<String>,
    uid_map: &HashMap<String, String>,
) {
    for item in items {
        let t = item
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if t.contains("section") {
            if let Some(sub) = item.get("rulebase").and_then(|x| x.as_array()) {
                ingest_rulebase_array(doc, sub, seen_uids, uid_map);
            }
            continue;
        }
        if t.contains("nat-rule") {
            ingest_nat_rule(doc, item, doc.nat_rules.len() + 1, uid_map);
        } else {
            ingest_rule(doc, item, doc.security_rules.len() + 1, uid_map);
        }
    }
}

fn name_of(v: &Value) -> String {
    v.get("name")
        .and_then(|x| x.as_str())
        .or_else(|| v.get("uid").and_then(|x| x.as_str()))
        .map(PolicyDocument::sanitize_name)
        .unwrap_or_else(|| "unnamed".into())
}

fn resolve_uid_or_name(raw: &str, uid_map: &HashMap<String, String>) -> String {
    let resolved = uid_map.get(raw).map(|s| s.as_str()).unwrap_or(raw);
    normalize_any(resolved)
}

fn members_of(v: &Value, key: &str, uid_map: &HashMap<String, String>) -> Vec<String> {
    v.get(key)
        .map(|x| match x {
            Value::Array(arr) => arr
                .iter()
                .filter_map(|m| extract_member_name(m, uid_map))
                .collect(),
            Value::Object(_) => extract_member_name(x, uid_map).into_iter().collect(),
            Value::String(s) => vec![resolve_uid_or_name(s, uid_map)],
            _ => vec![],
        })
        .unwrap_or_default()
}

fn extract_member_name(m: &Value, uid_map: &HashMap<String, String>) -> Option<String> {
    if let Some(s) = m.as_str() {
        Some(resolve_uid_or_name(s, uid_map))
    } else if let Some(n) = m.get("name").and_then(|n| n.as_str()) {
        Some(normalize_any(n))
    } else {
        m.get("uid")
            .and_then(|u| u.as_str())
            .map(|u| resolve_uid_or_name(u, uid_map))
    }
}

fn nat_translation_member(
    v: &Value,
    key: &str,
    uid_map: &HashMap<String, String>,
) -> Option<String> {
    members_of(v, key, uid_map)
        .into_iter()
        .find(|s| !s.eq_ignore_ascii_case("Original") && !s.eq_ignore_ascii_case("any"))
}

fn normalize_any(s: &str) -> String {
    if s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("all") {
        "any".into()
    } else {
        PolicyDocument::sanitize_name(s)
    }
}

fn ingest_object(
    doc: &mut PolicyDocument,
    v: &Value,
    seen_uids: &mut HashSet<String>,
    uid_map: &HashMap<String, String>,
) {
    if let Some(uid) = v.get("uid").and_then(|x| x.as_str()) {
        if !seen_uids.insert(uid.to_string()) {
            return;
        }
    }
    let t = v
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = name_of(v);

    if t == "host" || (t.contains("host") && !t.contains("group")) {
        let ip = v
            .get("ipv4-address")
            .or_else(|| v.get("ip-address"))
            .and_then(|x| x.as_str())
            .unwrap_or("0.0.0.0");
        doc.addresses.push(AddressObject {
            name,
            value: AddressValue::IpNetmask {
                value: normalize_cidr(ip, None),
            },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
            tags: vec![],
            associated_interface: None,
        });
    } else if t.contains("network") && !t.contains("group") {
        let ip = v
            .get("subnet4")
            .or_else(|| v.get("subnet"))
            .and_then(|x| x.as_str())
            .unwrap_or("0.0.0.0");
        let cidr = match v
            .get("mask-length4")
            .or_else(|| v.get("subnet-mask"))
        {
            Some(Value::Number(n)) => normalize_cidr(ip, Some(&n.to_string())),
            Some(Value::String(s)) => normalize_cidr(ip, Some(s)),
            _ => normalize_cidr(ip, Some("24")),
        };
        doc.addresses.push(AddressObject {
            name,
            value: AddressValue::IpNetmask { value: cidr },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
            tags: vec![],
            associated_interface: None,
        });
    } else if t.contains("address-range") || t.contains("range") {
        let from = v
            .get("ipv4-address-first")
            .and_then(|x| x.as_str())
            .unwrap_or("0.0.0.0");
        let to = v
            .get("ipv4-address-last")
            .and_then(|x| x.as_str())
            .unwrap_or("0.0.0.0");
        doc.addresses.push(AddressObject {
            name,
            value: AddressValue::IpRange {
                from: from.into(),
                to: to.into(),
            },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
            tags: vec![],
            associated_interface: None,
        });
    } else if t == "security-zone" {
        doc.zones.push(SecurityZone {
            name,
            interfaces: vec![],
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("group") && (t.contains("network") || t.contains("address") || t == "group")
    {
        doc.address_groups.push(AddressGroup {
            name,
            members: members_of(v, "members", uid_map),
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("service-tcp") || t == "service-tcp" {
        let port = json_port(v, "port");
        let source_port = v
            .get("source-port")
            .and_then(|x| x.as_str().map(str::to_string));
        doc.services.push(ServiceObject {
            name,
            value: ServiceValue::Tcp { port, source_port },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("service-udp") {
        let port = json_port(v, "port");
        let source_port = v
            .get("source-port")
            .and_then(|x| x.as_str().map(str::to_string));
        doc.services.push(ServiceObject {
            name,
            value: ServiceValue::Udp { port, source_port },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("service-icmp") {
        let icmp_type = v
            .get("icmp-type")
            .and_then(|x| x.as_u64())
            .and_then(|n| u8::try_from(n).ok());
        let icmp_code = v
            .get("icmp-code")
            .and_then(|x| x.as_u64())
            .and_then(|n| u8::try_from(n).ok());
        doc.services.push(ServiceObject {
            name,
            value: ServiceValue::Icmp {
                icmp_type,
                icmp_code,
            },
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("service-group") {
        doc.service_groups.push(ServiceGroup {
            name,
            members: members_of(v, "members", uid_map),
            description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        });
    } else if t.contains("nat-rule") {
        ingest_nat_rule(doc, v, doc.nat_rules.len() + 1, uid_map);
    }
}

fn json_port(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .or_else(|| x.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| "any".into())
}

fn ingest_nat_rule(
    doc: &mut PolicyDocument,
    v: &Value,
    idx: usize,
    uid_map: &HashMap<String, String>,
) {
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(PolicyDocument::sanitize_name)
        .unwrap_or_else(|| format!("cp_nat_{idx}"));
    let method = v
        .get("method")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut source = members_of(v, "original-source", uid_map);
    let mut destination = members_of(v, "original-destination", uid_map);
    let mut service = members_of(v, "original-service", uid_map);
    if source.is_empty() {
        source = vec!["any".into()];
    }
    if destination.is_empty() {
        destination = vec!["any".into()];
    }
    if service.is_empty() {
        service = vec!["any".into()];
    }

    let tsrc = nat_translation_member(v, "translated-source", uid_map);
    let tdst = nat_translation_member(v, "translated-destination", uid_map);
    let tsvc = nat_translation_member(v, "translated-service", uid_map);

    let nat_type = match (tsrc.is_some(), tdst.is_some(), method.as_str()) {
        (true, true, _) => NatType::Both,
        (false, true, _) => NatType::Destination,
        (true, false, "static") => NatType::Static,
        _ => NatType::Source,
    };

    doc.nat_rules.push(NatRule {
        name,
        nat_type,
        source,
        destination,
        service,
        translated_source: tsrc,
        translated_destination: tdst,
        translated_service: tsvc,
        disabled: v.get("enabled").and_then(|x| x.as_bool()) == Some(false),
        description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        ..Default::default()
    });
}

fn ingest_rule(
    doc: &mut PolicyDocument,
    v: &Value,
    idx: usize,
    uid_map: &HashMap<String, String>,
) {
    let t = v
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("access-rule")
        .to_ascii_lowercase();
    if t.contains("section") || t.contains("place-holder") {
        return;
    }
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(PolicyDocument::sanitize_name)
        .unwrap_or_else(|| format!("cp_rule_{idx}"));
    let raw_action = v
        .get("action")
        .and_then(|a| {
            a.get("name")
                .and_then(|n| n.as_str())
                .or_else(|| a.as_str().map(|s| uid_map.get(s).map(String::as_str).unwrap_or(s)))
        })
        .unwrap_or("Drop");
    let action = match raw_action.to_ascii_lowercase().as_str() {
        "accept" | "allow" => RuleAction::Allow,
        "reject" => RuleAction::ResetBoth,
        _ => RuleAction::Drop,
    };
    let mut source = members_of(v, "source", uid_map);
    let mut destination = members_of(v, "destination", uid_map);
    let mut service = members_of(v, "service", uid_map);
    if source.is_empty() {
        source = vec!["any".into()];
    }
    if destination.is_empty() {
        destination = vec!["any".into()];
    }
    if service.is_empty() {
        service = vec!["any".into()];
    }
    doc.security_rules.push(SecurityRule {
        name,
        source,
        destination,
        service,
        action,
        disabled: v.get("enabled").and_then(|x| x.as_bool()) == Some(false),
        description: v.get("comments").and_then(|x| x.as_str()).map(str::to_string),
        tags: vec!["checkpoint".into()],
        source_negate: v
            .get("source-negate")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        destination_negate: v
            .get("destination-negate")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        service_negate: v
            .get("service-negate")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        ..Default::default()
    });
}

fn parse_checkpoint_set(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Checkpoint);
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks = tokenize(line);
        if toks.len() < 3 {
            continue;
        }
        let cmd = toks[0].to_ascii_lowercase();
        let kind = toks[1].to_ascii_lowercase();

        if cmd == "add" && kind == "interface" && toks.len() >= 3 {
            doc.interfaces.push(NetworkInterface {
                name: PolicyDocument::sanitize_name(&unquote(&toks[2])),
                ip: None,
                vlan_id: None,
                parent: None,
                zone: None,
                role: None,
                description: None,
            });
            continue;
        }

        if cmd != "set" {
            continue;
        }

        match kind.as_str() {
            "interface" if toks.len() >= 5 => {
                let if_name = PolicyDocument::sanitize_name(&unquote(&toks[2]));
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("ipv4-address")) {
                    if let Some(ip) = toks.get(pos + 1) {
                        let mask = toks
                            .iter()
                            .position(|t| t.eq_ignore_ascii_case("mask-length"))
                            .and_then(|p| toks.get(p + 1))
                            .map(|s| s.as_str());
                        let cidr = normalize_cidr(ip, mask);
                        if let Some(existing) =
                            doc.interfaces.iter_mut().find(|i| i.name == if_name)
                        {
                            existing.ip = Some(cidr);
                        } else {
                            doc.interfaces.push(NetworkInterface {
                                name: if_name,
                                ip: Some(cidr),
                                vlan_id: None,
                                parent: None,
                                zone: None,
                                role: None,
                                description: None,
                            });
                        }
                    }
                }
            }
            "static-route" if toks.len() >= 4 => {
                let dst = normalize_cidr(&toks[2], None);
                let gw = toks
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("gateway"))
                    .and_then(|p| toks.get(p + 1))
                    .cloned();
                doc.static_routes.push(StaticRoute {
                    name: Some(format!("route_{}", doc.static_routes.len() + 1)),
                    destination: dst,
                    gateway: gw,
                    interface: None,
                    distance: None,
                    description: None,
                });
            }
            "host" if toks.len() >= 5 && toks[2].eq_ignore_ascii_case("name") => {
                let name = PolicyDocument::sanitize_name(&unquote(&toks[3]));
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("ip-address")) {
                    if let Some(ip) = toks.get(pos + 1) {
                        doc.addresses.push(AddressObject {
                            name,
                            value: AddressValue::IpNetmask {
                                value: normalize_cidr(&unquote(ip), None),
                            },
                            ..Default::default()
                        });
                    }
                }
            }
            "network" if toks.len() >= 5 && toks[2].eq_ignore_ascii_case("name") => {
                let name = PolicyDocument::sanitize_name(&unquote(&toks[3]));
                let subnet = toks
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("subnet"))
                    .and_then(|p| toks.get(p + 1))
                    .map(|s| unquote(s))
                    .unwrap_or_else(|| "0.0.0.0".into());
                let mask = toks
                    .iter()
                    .position(|t| {
                        t.eq_ignore_ascii_case("mask-length")
                            || t.eq_ignore_ascii_case("subnet-mask")
                    })
                    .and_then(|p| toks.get(p + 1))
                    .map(|s| unquote(s));
                doc.addresses.push(AddressObject {
                    name,
                    value: AddressValue::IpNetmask {
                        value: normalize_cidr(&subnet, mask.as_deref()),
                    },
                    ..Default::default()
                });
            }
            "access-rule" => {
                let mut rule = SecurityRule {
                    name: format!("cp_rule_{}", doc.security_rules.len() + 1),
                    tags: vec!["checkpoint".into()],
                    ..Default::default()
                };
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("action")) {
                    if let Some(a) = toks.get(pos + 1) {
                        rule.action = match a.to_ascii_lowercase().as_str() {
                            "accept" | "allow" => RuleAction::Allow,
                            "reject" => RuleAction::ResetBoth,
                            _ => RuleAction::Drop,
                        };
                    }
                }
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("source")) {
                    let members = collect_cp_set_members(&toks[pos + 1..]);
                    if !members.is_empty() {
                        rule.source = members;
                    }
                }
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("destination")) {
                    let members = collect_cp_set_members(&toks[pos + 1..]);
                    if !members.is_empty() {
                        rule.destination = members;
                    }
                }
                if let Some(pos) = toks.iter().position(|t| t.eq_ignore_ascii_case("service")) {
                    let members = collect_cp_set_members(&toks[pos + 1..]);
                    if !members.is_empty() {
                        rule.service = members;
                    }
                }
                doc.security_rules.push(rule);
            }
            _ => {}
        }
    }
    crate::builtins::materialize_builtin_services(&mut doc);
    doc.normalize_names(63);
    Ok(doc)
}

fn collect_cp_set_members(slice: &[String]) -> Vec<String> {
    let mut members = Vec::new();
    for t in slice {
        let l = t.to_ascii_lowercase();
        if matches!(
            l.as_str(),
            "source" | "destination" | "service" | "action" | "layer" | "rule"
        ) {
            break;
        }
        members.push(normalize_any(&unquote(t)));
    }
    members
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paginated_json_with_dictionary_and_nat_methods() {
        let sample = r#"[
          {
            "objects-dictionary": [
              {"uid":"u1","type":"host","name":"web","ipv4-address":"10.1.1.10"},
              {"uid":"u2","type":"service-tcp","name":"https","port":"443"},
              {"uid":"u-any","type":"CpmiAnyObject","name":"Any"},
              {"uid":"u-acc","type":"RulebaseAction","name":"Accept"}
            ],
            "rulebase": [
              {
                "type":"access-section",
                "rulebase":[
                  {"type":"access-rule","name":"allow-web","action":"u-acc",
                   "source":["u-any"],"destination":["u1"],"service":["u2"],
                   "source-negate":true}
                ]
              }
            ]
          },
          {
            "rulebase": [
              {
                "type":"nat-rule",
                "name":"nat1",
                "method":"static",
                "original-source":{"name":"web"},
                "translated-source":{"name":"pub_web"},
                "original-destination":{"name":"Any"},
                "translated-destination":{"name":"Original"}
              }
            ]
          }
        ]"#;
        let doc = parse_checkpoint(sample).unwrap();
        assert_eq!(doc.addresses.len(), 1);
        assert_eq!(doc.services.len(), 1);
        assert_eq!(doc.security_rules.len(), 1);
        assert_eq!(doc.security_rules[0].action, RuleAction::Allow);
        assert_eq!(doc.security_rules[0].source, vec!["any"]);
        assert_eq!(doc.security_rules[0].destination, vec!["web"]);
        assert!(doc.security_rules[0].source_negate);
        assert_eq!(doc.nat_rules.len(), 1);
        assert_eq!(doc.nat_rules[0].nat_type, NatType::Static);
        assert_eq!(doc.nat_rules[0].translated_destination, None);
    }
}
