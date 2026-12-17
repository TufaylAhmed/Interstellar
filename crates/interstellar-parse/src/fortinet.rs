//! FortiGate (`config ...` / `edit` / `set` / `next` / `end`) parser.

use crate::util::{join_multiline_quotes, parse_forti_portrange, tokenize, unquote, NameAllocator};
use anyhow::Result;
use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{
    AddressGroup, AddressObject, AddressValue, IkeGateway, IpsecTunnel, NatRule, NatType,
    NetworkInterface, PolicyDocument, RuleAction, ScheduleObject, SecurityProfileGroup,
    SecurityRule, SecurityZone, ServiceGroup, ServiceObject, ServiceValue, StaticRoute, Vendor,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Global,
    Interface,
    Zone,
    Sdwan,
    SdwanMembers,
    Address,
    AddrGrp,
    Service,
    ServiceGrp,
    Policy,
    Vip,
    VipGrp,
    IpPool,
    CentralSnat,
    ScheduleRecurring,
    ScheduleOnetime,
    StaticRoute,
    VpnIpsecPhase1,
    VpnIpsecPhase2,
    ProfileGroup,
    Other,
}

fn normalize_forti_any(s: &str, alloc: &NameAllocator) -> String {
    if s.eq_ignore_ascii_case("all") || s.eq_ignore_ascii_case("any") {
        "any".into()
    } else {
        alloc.resolve(s)
    }
}

fn parse_ip_or_range(raw: &str) -> AddressValue {
    let s = raw.trim();
    if let Some((a, b)) = s.split_once('-') {
        if !a.trim().is_empty() && !b.trim().is_empty() {
            return AddressValue::IpRange {
                from: a.trim().to_string(),
                to: b.trim().to_string(),
            };
        }
    }
    AddressValue::IpNetmask {
        value: normalize_cidr(s, None),
    }
}

pub fn parse_fortinet(text: &str) -> Result<PolicyDocument> {
    let mut doc = PolicyDocument::new(Vendor::Fortinet);
    let mut stack: Vec<Block> = Vec::new();
    let mut current_raw_name: Option<String> = None;

    let mut addr_alloc = NameAllocator::default();
    let mut svc_alloc = NameAllocator::default();
    let mut rule_alloc = NameAllocator::default();
    let mut nat_alloc = NameAllocator::default();

    // Address staging
    let mut addr_active = false;
    let mut addr_type: Option<String> = None;
    let mut addr_subnet: Option<String> = None;
    let mut addr_wildcard: Option<String> = None;
    let mut addr_fqdn: Option<String> = None;
    let mut addr_start: Option<String> = None;
    let mut addr_end: Option<String> = None;
    let mut addr_country: Option<String> = None;
    let mut addr_mac: Option<String> = None;
    let mut addr_subtype: Option<String> = None;
    let mut addr_assoc_if: Option<String> = None;
    let mut addr_comment: Option<String> = None;

    // Group staging
    let mut agrp: Option<AddressGroup> = None;
    let mut sgrp: Option<ServiceGroup> = None;
    let mut vgrp: Option<AddressGroup> = None;

    // Service staging
    let mut svc: Option<ServiceObject> = None;
    let mut svc_proto: Option<String> = None;
    let mut svc_tcp: Option<(String, Option<String>)> = None;
    let mut svc_udp: Option<(String, Option<String>)> = None;
    let mut svc_proto_num: Option<u8> = None;
    let mut svc_icmp_type: Option<u8> = None;
    let mut svc_icmp_code: Option<u8> = None;

    // Policy staging
    let mut rule: Option<SecurityRule> = None;
    let mut rule_raw_name: Option<String> = None;
    let mut pol_ippool = false;
    let mut pol_poolname: Option<String> = None;
    let mut pol_inet_svc = false;

    // VIP staging
    let mut vip_active = false;
    let mut vip_extip: Option<String> = None;
    let mut vip_mappedip: Option<String> = None;
    let mut vip_extintf: Option<String> = None;
    let mut vip_portforward = false;
    let mut vip_extport: Option<String> = None;
    let mut vip_mappedport: Option<String> = None;
    let mut vip_proto: Option<String> = None;
    let mut vip_comment: Option<String> = None;

    // IPPool staging
    let mut pool_active = false;
    let mut pool_start: Option<String> = None;
    let mut pool_end: Option<String> = None;
    let mut pool_comment: Option<String> = None;

    // Central SNAT staging
    let mut csnat: Option<NatRule> = None;

    // Interface / Zone / SD-WAN / Route / Schedule / VPN / Profile staging
    let mut iface: Option<NetworkInterface> = None;
    let mut zone: Option<SecurityZone> = None;
    let mut sdwan_mem_active = false;
    let mut sdwan_mem_if: Option<String> = None;
    let mut sdwan_mem_zone: Option<String> = None;
    let mut route: Option<StaticRoute> = None;
    let mut sched: Option<ScheduleObject> = None;
    let mut ike: Option<IkeGateway> = None;
    let mut ipsec: Option<IpsecTunnel> = None;
    let mut pgrp: Option<SecurityProfileGroup> = None;

    for (lineno, raw) in join_multiline_quotes(text).into_iter().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            if line.starts_with("#config-version=") {
                doc.source_version = Some(line.trim_start_matches("#config-version=").to_string());
            }
            continue;
        }
        let toks = tokenize(line);
        if toks.is_empty() {
            continue;
        }

        match toks[0].as_str() {
            "config" => {
                let path = toks[1..].join(" ").to_ascii_lowercase();
                let block = if stack.as_slice() == [Block::Sdwan] {
                    match path.as_str() {
                        "zone" => Block::Zone,
                        "members" => Block::SdwanMembers,
                        _ => Block::Other,
                    }
                } else if !stack.is_empty() {
                    // Nested config inside an outer config block (e.g. ssl-ssh-profile -> https)
                    Block::Other
                } else {
                    match path.as_str() {
                        "system global" => Block::Global,
                        "system interface" => Block::Interface,
                        "system zone" => Block::Zone,
                        "system sdwan" => Block::Sdwan,
                        "firewall address" => Block::Address,
                        "firewall addrgrp" => Block::AddrGrp,
                        "firewall service custom" => Block::Service,
                        "firewall service group" => Block::ServiceGrp,
                        "firewall policy" => Block::Policy,
                        "firewall vip" => Block::Vip,
                        "firewall vipgrp" => Block::VipGrp,
                        "firewall ippool" => Block::IpPool,
                        "firewall central-snat-map" => Block::CentralSnat,
                        "firewall schedule recurring" => Block::ScheduleRecurring,
                        "firewall schedule onetime" => Block::ScheduleOnetime,
                        "router static" => Block::StaticRoute,
                        "vpn ipsec phase1-interface" | "vpn ipsec phase1" => Block::VpnIpsecPhase1,
                        "vpn ipsec phase2-interface" | "vpn ipsec phase2" => Block::VpnIpsecPhase2,
                        "firewall profile-group" | "firewall profile group" => Block::ProfileGroup,
                        _ => Block::Other,
                    }
                };
                stack.push(block);
            }
            "edit" => {
                let top = stack.last().copied();
                if matches!(top, None | Some(Block::Other) | Some(Block::Global) | Some(Block::Sdwan)) {
                    continue;
                }
                let raw_name = unquote(
                    &toks.get(1).cloned().unwrap_or_else(|| format!("obj_{lineno}")),
                );
                current_raw_name = Some(raw_name.clone());

                match top {
                    Some(Block::Address) => {
                        addr_active = true;
                        addr_type = None;
                        addr_subnet = None;
                        addr_wildcard = None;
                        addr_fqdn = None;
                        addr_start = None;
                        addr_end = None;
                        addr_country = None;
                        addr_mac = None;
                        addr_subtype = None;
                        addr_assoc_if = None;
                        addr_comment = None;
                    }
                    Some(Block::AddrGrp) => {
                        agrp = Some(AddressGroup {
                            name: addr_alloc.alloc(&raw_name),
                            members: vec![],
                            description: None,
                        });
                    }
                    Some(Block::Service) => {
                        svc_proto = None;
                        svc_tcp = None;
                        svc_udp = None;
                        svc_proto_num = None;
                        svc_icmp_type = None;
                        svc_icmp_code = None;
                        svc = Some(ServiceObject {
                            name: svc_alloc.alloc(&raw_name),
                            value: ServiceValue::Any,
                            description: None,
                        });
                    }
                    Some(Block::ServiceGrp) => {
                        sgrp = Some(ServiceGroup {
                            name: svc_alloc.alloc(&raw_name),
                            members: vec![],
                            description: None,
                        });
                    }
                    Some(Block::Policy) => {
                        rule_raw_name = Some(format!("rule_{raw_name}"));
                        pol_ippool = false;
                        pol_poolname = None;
                        pol_inet_svc = false;
                        rule = Some(SecurityRule {
                            name: format!("rule_{raw_name}"),
                            tags: vec!["fortinet".into()],
                            ..Default::default()
                        });
                    }
                    Some(Block::Vip) => {
                        vip_active = true;
                        vip_extip = None;
                        vip_mappedip = None;
                        vip_extintf = None;
                        vip_portforward = false;
                        vip_extport = None;
                        vip_mappedport = None;
                        vip_proto = None;
                        vip_comment = None;
                    }
                    Some(Block::VipGrp) => {
                        vgrp = Some(AddressGroup {
                            name: addr_alloc.alloc(&raw_name),
                            members: vec![],
                            description: None,
                        });
                    }
                    Some(Block::IpPool) => {
                        pool_active = true;
                        pool_start = None;
                        pool_end = None;
                        pool_comment = None;
                    }
                    Some(Block::CentralSnat) => {
                        csnat = Some(NatRule {
                            name: nat_alloc.alloc(&format!("csnat_{raw_name}")),
                            nat_type: NatType::Source,
                            ..Default::default()
                        });
                    }
                    Some(Block::Interface) => {
                        iface = Some(NetworkInterface {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            ip: None,
                            vlan_id: None,
                            parent: None,
                            zone: None,
                            role: None,
                            description: None,
                        });
                    }
                    Some(Block::Zone) => {
                        zone = Some(SecurityZone {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            interfaces: vec![],
                            description: None,
                        });
                    }
                    Some(Block::SdwanMembers) => {
                        sdwan_mem_active = true;
                        sdwan_mem_if = None;
                        sdwan_mem_zone = None;
                    }
                    Some(Block::StaticRoute) => {
                        route = Some(StaticRoute {
                            name: Some(format!("route_{raw_name}")),
                            destination: "0.0.0.0/0".into(),
                            gateway: None,
                            interface: None,
                            distance: None,
                            description: None,
                        });
                    }
                    Some(Block::ScheduleRecurring) | Some(Block::ScheduleOnetime) => {
                        sched = Some(ScheduleObject {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            kind: if top == Some(Block::ScheduleRecurring) {
                                "recurring".into()
                            } else {
                                "onetime".into()
                            },
                            days: vec![],
                            start: None,
                            end: None,
                        });
                    }
                    Some(Block::VpnIpsecPhase1) => {
                        ike = Some(IkeGateway {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            peer_ip: "0.0.0.0".into(),
                            local_ip: None,
                            pre_shared_key: None,
                            ike_version: "ikev1".into(),
                        });
                    }
                    Some(Block::VpnIpsecPhase2) => {
                        ipsec = Some(IpsecTunnel {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            ike_gateway: String::new(),
                            tunnel_interface: None,
                            proxy_ids: vec![],
                        });
                    }
                    Some(Block::ProfileGroup) => {
                        pgrp = Some(SecurityProfileGroup {
                            name: PolicyDocument::sanitize_name(&raw_name),
                            virus: None,
                            spyware: None,
                            vulnerability: None,
                            url_filtering: None,
                            file_blocking: None,
                            wildfire: None,
                        });
                    }
                    _ => {}
                }
            }
            "set" => {
                if toks.len() < 2 {
                    continue;
                }
                let top = stack.last().copied();
                if matches!(top, None | Some(Block::Other)) {
                    continue;
                }
                let key = toks[1].as_str();
                let vals: Vec<String> = toks[2..].iter().map(|s| unquote(s)).collect();
                let joined = vals.join(" ");

                if top == Some(Block::Global) && key == "hostname" {
                    doc.source_name = Some(joined);
                    continue;
                }

                if top == Some(Block::Address) && addr_active {
                    match key {
                        "type" => addr_type = Some(joined.to_ascii_lowercase()),
                        "subnet" => {
                            if vals.len() >= 2 {
                                addr_subnet = Some(normalize_cidr(&vals[0], Some(&vals[1])));
                            } else if vals.len() == 1 {
                                addr_subnet = Some(normalize_cidr(&vals[0], None));
                            }
                        }
                        "wildcard" => {
                            addr_wildcard = Some(joined.clone());
                        }
                        "fqdn" => addr_fqdn = Some(joined.clone()),
                        "start-ip" => addr_start = Some(joined.clone()),
                        "end-ip" => addr_end = Some(joined.clone()),
                        "country" => addr_country = Some(joined.clone()),
                        "macaddr" => addr_mac = Some(joined.clone()),
                        "sub-type" => addr_subtype = Some(joined.clone()),
                        "interface" | "associated-interface" => {
                            addr_assoc_if = Some(PolicyDocument::sanitize_name(&joined));
                        }
                        "comment" | "description" => addr_comment = Some(joined.clone()),
                        _ => {}
                    }
                } else if top == Some(Block::AddrGrp) {
                    if let Some(g) = agrp.as_mut() {
                        if key == "member" {
                            g.members = vals
                                .iter()
                                .map(|m| normalize_forti_any(m, &addr_alloc))
                                .collect();
                        } else if key == "comment" {
                            g.description = Some(joined.clone());
                        }
                    }
                } else if top == Some(Block::Service) {
                    if let Some(s) = svc.as_mut() {
                        match key {
                            "protocol" => svc_proto = Some(joined.to_ascii_uppercase()),
                            "protocol-number" => svc_proto_num = joined.parse::<u8>().ok(),
                            "icmptype" => svc_icmp_type = joined.parse::<u8>().ok(),
                            "icmpcode" => svc_icmp_code = joined.parse::<u8>().ok(),
                            "tcp-portrange" => svc_tcp = Some(parse_forti_portrange(&joined)),
                            "udp-portrange" => svc_udp = Some(parse_forti_portrange(&joined)),
                            "comment" => s.description = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::ServiceGrp) {
                    if let Some(g) = sgrp.as_mut() {
                        if key == "member" {
                            g.members = vals
                                .iter()
                                .map(|m| normalize_forti_any(m, &svc_alloc))
                                .collect();
                        } else if key == "comment" {
                            g.description = Some(joined.clone());
                        }
                    }
                } else if top == Some(Block::Policy) {
                    if let Some(r) = rule.as_mut() {
                        match key {
                            "name" => rule_raw_name = Some(joined.clone()),
                            "srcintf" => {
                                r.from_zones = vals
                                    .iter()
                                    .map(|z| normalize_zone(z))
                                    .collect();
                            }
                            "dstintf" => {
                                r.to_zones = vals
                                    .iter()
                                    .map(|z| normalize_zone(z))
                                    .collect();
                            }
                            "srcaddr" => {
                                r.source = vals
                                    .iter()
                                    .map(|z| normalize_forti_any(z, &addr_alloc))
                                    .collect();
                            }
                            "dstaddr" => {
                                r.destination = vals
                                    .iter()
                                    .map(|z| normalize_forti_any(z, &addr_alloc))
                                    .collect();
                            }
                            "service" => {
                                r.service = vals
                                    .iter()
                                    .map(|z| normalize_forti_any(z, &svc_alloc))
                                    .collect();
                            }
                            "action" => {
                                r.action = match joined.to_ascii_lowercase().as_str() {
                                    "accept" => RuleAction::Allow,
                                    "deny" => RuleAction::Deny,
                                    _ => RuleAction::Drop,
                                };
                            }
                            "status" => r.disabled = joined.eq_ignore_ascii_case("disable"),
                            "comments" | "comment" => r.description = Some(joined.clone()),
                            "srcaddr-negate" => {
                                r.source_negate = joined.eq_ignore_ascii_case("enable");
                            }
                            "dstaddr-negate" => {
                                r.destination_negate = joined.eq_ignore_ascii_case("enable");
                            }
                            "service-negate" => {
                                r.service_negate = joined.eq_ignore_ascii_case("enable");
                            }
                            "groups" | "users" => {
                                for v in &vals {
                                    if !r.source_users.contains(v) {
                                        r.source_users.push(v.clone());
                                    }
                                }
                            }
                            "schedule" => {
                                if !joined.eq_ignore_ascii_case("always") {
                                    r.schedule = Some(PolicyDocument::sanitize_name(&joined));
                                }
                            }
                            "internet-service" => {
                                pol_inet_svc = joined.eq_ignore_ascii_case("enable");
                            }
                            "internet-service-name" => {
                                r.internet_services.extend(vals.clone());
                            }
                            "nat" => {
                                r.nat_enabled = joined.eq_ignore_ascii_case("enable");
                            }
                            "ippool" => {
                                pol_ippool = joined.eq_ignore_ascii_case("enable");
                            }
                            "poolname" => {
                                pol_poolname = vals.first().cloned();
                            }
                            "logtraffic" => {
                                r.log_end = !joined.eq_ignore_ascii_case("disable");
                            }
                            "logtraffic-start" => {
                                r.log_start = joined.eq_ignore_ascii_case("enable");
                            }
                            "profile-group" => {
                                r.profile_group = Some(PolicyDocument::sanitize_name(&joined));
                            }
                            "av-profile" => {
                                r.profiles.insert("virus".into(), joined.clone());
                            }
                            "ips-sensor" => {
                                r.profiles.insert("vulnerability".into(), joined.clone());
                            }
                            "webfilter-profile" => {
                                r.profiles.insert("url-filtering".into(), joined.clone());
                            }
                            "dnsfilter-profile" => {
                                r.profiles.insert("dns-security".into(), joined.clone());
                            }
                            "application-list" => {
                                r.profiles.insert("application-list".into(), joined.clone());
                            }
                            "ssl-ssh-profile" => {
                                r.profiles.insert("ssl-ssh".into(), joined.clone());
                            }
                            _ => {}
                        }
                    }
                } else if top == Some(Block::Vip) && vip_active {
                    match key {
                        "extip" => vip_extip = Some(joined.clone()),
                        "mappedip" | "mapped-addr" => vip_mappedip = Some(joined.clone()),
                        "extintf" => vip_extintf = Some(joined.clone()),
                        "portforward" => vip_portforward = joined.eq_ignore_ascii_case("enable"),
                        "extport" => vip_extport = Some(joined.clone()),
                        "mappedport" => vip_mappedport = Some(joined.clone()),
                        "protocol" => vip_proto = Some(joined.to_ascii_lowercase()),
                        "comment" => vip_comment = Some(joined.clone()),
                        _ => {}
                    }
                } else if top == Some(Block::VipGrp) {
                    if let Some(g) = vgrp.as_mut() {
                        if key == "member" {
                            g.members = vals
                                .iter()
                                .map(|m| normalize_forti_any(m, &addr_alloc))
                                .collect();
                        } else if key == "comment" {
                            g.description = Some(joined.clone());
                        }
                    }
                } else if top == Some(Block::IpPool) && pool_active {
                    match key {
                        "startip" => pool_start = Some(joined.clone()),
                        "endip" => pool_end = Some(joined.clone()),
                        "comments" | "comment" => pool_comment = Some(joined.clone()),
                        _ => {}
                    }
                } else if top == Some(Block::CentralSnat) {
                    if let Some(n) = csnat.as_mut() {
                        match key {
                            "srcintf" => n.from_zones = vals.iter().map(|z| normalize_zone(z)).collect(),
                            "dstintf" => n.to_zones = vals.iter().map(|z| normalize_zone(z)).collect(),
                            "orig-addr" => {
                                n.source = vals
                                    .iter()
                                    .map(|m| normalize_forti_any(m, &addr_alloc))
                                    .collect();
                            }
                            "dst-addr" => {
                                n.destination = vals
                                    .iter()
                                    .map(|m| normalize_forti_any(m, &addr_alloc))
                                    .collect();
                            }
                            "nat-ippool" => {
                                n.translated_source = vals.first().map(|m| addr_alloc.resolve(m));
                            }
                            "status" => n.disabled = joined.eq_ignore_ascii_case("disable"),
                            "comments" => n.description = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::Interface) {
                    if let Some(i) = iface.as_mut() {
                        match key {
                            "ip" => {
                                if vals.len() >= 2 {
                                    i.ip = Some(normalize_cidr(&vals[0], Some(&vals[1])));
                                } else if vals.len() == 1 {
                                    i.ip = Some(normalize_cidr(&vals[0], None));
                                }
                            }
                            "vlanid" => i.vlan_id = joined.parse::<u16>().ok(),
                            "interface" => i.parent = Some(PolicyDocument::sanitize_name(&joined)),
                            "role" => i.role = Some(joined.clone()),
                            "alias" | "description" => i.description = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::Zone) {
                    if let Some(z) = zone.as_mut() {
                        match key {
                            "interface" => {
                                z.interfaces = vals
                                    .iter()
                                    .map(|v| PolicyDocument::sanitize_name(v))
                                    .collect();
                            }
                            "description" => z.description = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::SdwanMembers) && sdwan_mem_active {
                    match key {
                        "interface" => sdwan_mem_if = Some(PolicyDocument::sanitize_name(&joined)),
                        "zone" => sdwan_mem_zone = Some(PolicyDocument::sanitize_name(&joined)),
                        _ => {}
                    }
                } else if top == Some(Block::StaticRoute) {
                    if let Some(rt) = route.as_mut() {
                        match key {
                            "dst" => {
                                if vals.len() >= 2 {
                                    rt.destination = normalize_cidr(&vals[0], Some(&vals[1]));
                                } else if vals.len() == 1 {
                                    rt.destination = normalize_cidr(&vals[0], None);
                                }
                            }
                            "gateway" => rt.gateway = Some(joined.clone()),
                            "device" => rt.interface = Some(PolicyDocument::sanitize_name(&joined)),
                            "distance" => rt.distance = joined.parse::<u32>().ok(),
                            "comment" => rt.description = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if matches!(top, Some(Block::ScheduleRecurring) | Some(Block::ScheduleOnetime)) {
                    if let Some(sc) = sched.as_mut() {
                        match key {
                            "day" => sc.days = vals.clone(),
                            "start" => sc.start = Some(joined.clone()),
                            "end" => sc.end = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::VpnIpsecPhase1) {
                    if let Some(g) = ike.as_mut() {
                        match key {
                            "remote-gw" => g.peer_ip = joined.clone(),
                            "psksecret" => g.pre_shared_key = Some(joined.clone()),
                            "ike-version" => g.ike_version = format!("ikev{joined}"),
                            "interface" => g.local_ip = Some(joined.clone()),
                            _ => {}
                        }
                    }
                } else if top == Some(Block::VpnIpsecPhase2) {
                    if let Some(t) = ipsec.as_mut() {
                        match key {
                            "phase1name" => t.ike_gateway = PolicyDocument::sanitize_name(&joined),
                            "src-subnet" | "dst-subnet" => {
                                let norm = if vals.len() >= 2 {
                                    normalize_cidr(&vals[0], Some(&vals[1]))
                                } else {
                                    normalize_cidr(&joined, None)
                                };
                                t.proxy_ids.push(norm);
                            }
                            _ => {}
                        }
                    }
                } else if top == Some(Block::ProfileGroup) {
                    if let Some(p) = pgrp.as_mut() {
                        match key {
                            "av-profile" => p.virus = Some(joined.clone()),
                            "ips-sensor" => p.vulnerability = Some(joined.clone()),
                            "webfilter-profile" => p.url_filtering = Some(joined.clone()),
                            _ => {}
                        }
                    }
                }
            }
            "next" | "end" => {
                let top = stack.last().copied();
                let should_flush = !matches!(
                    top,
                    None | Some(Block::Other) | Some(Block::Global) | Some(Block::Sdwan)
                ) && (toks[0] == "next" || current_raw_name.is_some());

                if should_flush {
                    if addr_active {
                        if let Some(raw_n) = current_raw_name.as_deref() {
                            let name = addr_alloc.alloc(raw_n);
                            let kind = addr_type.as_deref().unwrap_or("ipmask");
                            let value = match kind {
                                "geography" => AddressValue::Country {
                                    code: addr_country
                                        .take()
                                        .unwrap_or_else(|| "XX".into()),
                                },
                                "mac" => AddressValue::Mac {
                                    value: addr_mac
                                        .take()
                                        .unwrap_or_else(|| "00:00:00:00:00:00".into()),
                                },
                                "dynamic" => AddressValue::Dynamic {
                                    sub_type: addr_subtype
                                        .take()
                                        .unwrap_or_else(|| "dynamic".into()),
                                },
                                "fqdn" => {
                                    let val = addr_fqdn.take().unwrap_or_default();
                                    if val.contains('*') {
                                        doc.warnings.push(format!(
                                            "address '{name}' uses wildcard FQDN '{val}' (PAN-OS requires URL category or EDL)"
                                        ));
                                    }
                                    AddressValue::Fqdn { value: val }
                                }
                                "iprange" => AddressValue::IpRange {
                                    from: addr_start.take().unwrap_or_else(|| "0.0.0.0".into()),
                                    to: addr_end.take().unwrap_or_else(|| "0.0.0.0".into()),
                                },
                                "wildcard" => {
                                    let raw_w = addr_wildcard.take().unwrap_or_default();
                                    let mut parts = raw_w.split_whitespace();
                                    AddressValue::IpWildcard {
                                        ip: parts.next().unwrap_or("0.0.0.0").into(),
                                        mask: parts.next().unwrap_or("0.0.0.0").into(),
                                    }
                                }
                                "interface-subnet" => {
                                    if let Some(sub) = addr_subnet.take() {
                                        AddressValue::IpNetmask { value: sub }
                                    } else {
                                        let if_ref = addr_assoc_if
                                            .as_deref()
                                            .unwrap_or(name.as_str());
                                        if let Some(found) = doc.interfaces.iter().find(|i| {
                                            i.name.eq_ignore_ascii_case(if_ref)
                                                || name.eq_ignore_ascii_case(&i.name)
                                        }) {
                                            if let Some(ip) = found.ip.as_deref() {
                                                AddressValue::IpNetmask {
                                                    value: ip.to_string(),
                                                }
                                            } else {
                                                doc.warnings.push(format!(
                                                    "address '{name}' (interface-subnet '{if_ref}') has no interface IP; defaulted to 0.0.0.0/0"
                                                ));
                                                AddressValue::IpNetmask {
                                                    value: "0.0.0.0/0".into(),
                                                }
                                            }
                                        } else {
                                            doc.warnings.push(format!(
                                                "address '{name}' (type 'interface-subnet') had no subnet; defaulted to 0.0.0.0/0"
                                            ));
                                            AddressValue::IpNetmask {
                                                value: "0.0.0.0/0".into(),
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    if let Some(fqdn) = addr_fqdn.take() {
                                        if fqdn.contains('*') {
                                            doc.warnings.push(format!(
                                                "address '{name}' uses wildcard FQDN '{fqdn}'"
                                            ));
                                        }
                                        AddressValue::Fqdn { value: fqdn }
                                    } else if let (Some(from), Some(to)) =
                                        (addr_start.take(), addr_end.take())
                                    {
                                        AddressValue::IpRange { from, to }
                                    } else if let Some(sub) = addr_subnet.take() {
                                        AddressValue::IpNetmask { value: sub }
                                    } else {
                                        doc.warnings.push(format!(
                                            "address '{name}' (type '{kind}') had no subnet; defaulted to 0.0.0.0/0"
                                        ));
                                        AddressValue::IpNetmask {
                                            value: "0.0.0.0/0".into(),
                                        }
                                    }
                                }
                            };
                            upsert_address(
                                &mut doc,
                                AddressObject {
                                    name,
                                    value,
                                    description: addr_comment.take(),
                                    tags: vec![],
                                    associated_interface: addr_assoc_if.take(),
                                },
                            );
                        }
                        addr_active = false;
                    }

                    if let Some(g) = agrp.take() {
                        upsert_address_group(&mut doc, g);
                    }
                    if let Some(g) = vgrp.take() {
                        upsert_address_group(&mut doc, g);
                    }

                    if let Some(mut s) = svc.take() {
                        s.value = match (
                            svc_proto.as_deref(),
                            svc_tcp.as_ref(),
                            svc_udp.as_ref(),
                        ) {
                            (_, Some((tp, ts)), Some((up, us))) => ServiceValue::TcpUdp {
                                port: tp.clone(),
                                udp_port: if up == tp { None } else { Some(up.clone()) },
                                source_port: ts.clone().or_else(|| us.clone()),
                            },
                            (_, Some((tp, ts)), None) => ServiceValue::Tcp {
                                port: tp.clone(),
                                source_port: ts.clone(),
                            },
                            (_, None, Some((up, us))) => ServiceValue::Udp {
                                port: up.clone(),
                                source_port: us.clone(),
                            },
                            (Some("ICMP"), _, _) | (Some("ICMP6"), _, _) => ServiceValue::Icmp {
                                icmp_type: svc_icmp_type,
                                icmp_code: svc_icmp_code,
                            },
                            (Some("IP"), _, _) => match svc_proto_num {
                                Some(p) => ServiceValue::Protocol { protocol: p },
                                None => ServiceValue::Any,
                            },
                            _ => ServiceValue::Any,
                        };
                        upsert_service(&mut doc, s);
                        svc_proto = None;
                        svc_tcp = None;
                        svc_udp = None;
                        svc_proto_num = None;
                        svc_icmp_type = None;
                        svc_icmp_code = None;
                    }

                    if let Some(g) = sgrp.take() {
                        upsert_service_group(&mut doc, g);
                    }

                    if let Some(mut r) = rule.take() {
                        let raw_rn = rule_raw_name.take().unwrap_or(r.name);
                        r.name = rule_alloc.alloc(&raw_rn);
                        if pol_inet_svc && !r.internet_services.is_empty() {
                            doc.warnings.push(format!(
                                "policy '{}' uses FortiGuard Internet Service ({}) — map to PAN-OS App-ID/EDL",
                                r.name,
                                r.internet_services.join(", ")
                            ));
                        }
                        if r.nat_enabled {
                            let nat_name = nat_alloc.alloc(&format!("snat_pol_{}", r.name));
                            let translated_source = if pol_ippool {
                                pol_poolname.as_ref().map(|p| addr_alloc.resolve(p))
                            } else {
                                None
                            };
                            let iface_fallback = if translated_source.is_none() {
                                r.to_zones
                                    .first()
                                    .filter(|z| *z != "any")
                                    .cloned()
                            } else {
                                None
                            };
                            doc.nat_rules.push(NatRule {
                                name: nat_name,
                                nat_type: NatType::Source,
                                from_zones: r.from_zones.clone(),
                                to_zones: r.to_zones.clone(),
                                source: r.source.clone(),
                                destination: r.destination.clone(),
                                service: r.service.clone(),
                                translated_source,
                                source_translation_interface: iface_fallback,
                                disabled: r.disabled,
                                description: Some(format!("from policy {}", r.name)),
                                ..Default::default()
                            });
                        }
                        doc.security_rules.push(r);
                    }

                    if vip_active {
                        if let Some(raw_n) = current_raw_name.as_deref() {
                            let vip_name = addr_alloc.alloc(raw_n);
                            let ext_val = vip_extip
                                .take()
                                .map(|e| parse_ip_or_range(&e))
                                .unwrap_or(AddressValue::IpNetmask {
                                    value: "0.0.0.0/32".into(),
                                });
                            doc.addresses.push(AddressObject {
                                name: vip_name.clone(),
                                value: ext_val,
                                description: Some("fortinet vip external".into()),
                                tags: vec!["vip".into()],
                                associated_interface: None,
                            });

                            let mapped_name = vip_mappedip.take().map(|m| {
                                let mn = addr_alloc.alloc(&format!("mapped_{raw_n}"));
                                doc.addresses.push(AddressObject {
                                    name: mn.clone(),
                                    value: parse_ip_or_range(&m),
                                    description: Some(format!("fortinet vip mapped for {vip_name}")),
                                    tags: vec!["vip-mapped".into()],
                                    associated_interface: None,
                                });
                                mn
                            });

                            let mut svc_list = vec!["any".into()];
                            let proto = vip_proto.take();
                            let extp = vip_extport.take();
                            let mapp = vip_mappedport.take();
                            if vip_portforward {
                                if let Some(ref port_str) = extp {
                                    let svc_name = svc_alloc.alloc(&format!("svc_vip_{raw_n}"));
                                    let p_norm = port_str.replace(' ', ",");
                                    let svc_val = match proto.as_deref() {
                                        Some("udp") => ServiceValue::Udp {
                                            port: p_norm,
                                            source_port: None,
                                        },
                                        Some("sctp") => ServiceValue::Protocol { protocol: 132 },
                                        _ => ServiceValue::Tcp {
                                            port: p_norm,
                                            source_port: None,
                                        },
                                    };
                                    doc.services.push(ServiceObject {
                                        name: svc_name.clone(),
                                        value: svc_val,
                                        description: Some(format!("vip port-forward for {vip_name}")),
                                    });
                                    svc_list = vec![svc_name];
                                }
                            }

                            let from_zone = vip_extintf
                                .take()
                                .map(|z| normalize_zone(&z))
                                .unwrap_or_else(|| "any".into());

                            doc.nat_rules.push(NatRule {
                                name: nat_alloc.alloc(&format!("vip_{raw_n}")),
                                nat_type: NatType::Destination,
                                from_zones: vec![from_zone],
                                to_zones: vec!["any".into()],
                                source: vec!["any".into()],
                                destination: vec![vip_name],
                                service: svc_list,
                                translated_destination: mapped_name,
                                original_port: if vip_portforward { extp } else { None },
                                translated_port: if vip_portforward { mapp } else { None },
                                protocol: proto,
                                description: vip_comment.take(),
                                ..Default::default()
                            });
                        }
                        vip_active = false;
                    }

                    if pool_active {
                        if let Some(raw_n) = current_raw_name.as_deref() {
                            let pool_name = addr_alloc.alloc(raw_n);
                            let value = match (pool_start.take(), pool_end.take()) {
                                (Some(s), Some(e)) if s == e => AddressValue::IpNetmask {
                                    value: normalize_cidr(&s, None),
                                },
                                (Some(s), Some(e)) => AddressValue::IpRange { from: s, to: e },
                                (Some(s), None) => AddressValue::IpNetmask {
                                    value: normalize_cidr(&s, None),
                                },
                                _ => AddressValue::IpNetmask {
                                    value: "0.0.0.0/32".into(),
                                },
                            };
                            doc.addresses.push(AddressObject {
                                name: pool_name,
                                value,
                                description: pool_comment.take().or_else(|| Some("fortinet ippool".into())),
                                tags: vec!["ippool".into()],
                                associated_interface: None,
                            });
                        }
                        pool_active = false;
                    }

                    if let Some(n) = csnat.take() {
                        doc.nat_rules.push(n);
                    }
                    if let Some(i) = iface.take() {
                        upsert_interface(&mut doc, i);
                    }
                    if let Some(z) = zone.take() {
                        upsert_zone(&mut doc, z);
                    }
                    if sdwan_mem_active {
                        if let Some(if_name) = sdwan_mem_if.take() {
                            let zname = sdwan_mem_zone
                                .take()
                                .unwrap_or_else(|| "virtual-wan-link".into());
                            upsert_zone(
                                &mut doc,
                                SecurityZone {
                                    name: zname,
                                    interfaces: vec![if_name],
                                    description: Some("FortiGate SD-WAN zone".into()),
                                },
                            );
                        }
                        sdwan_mem_zone = None;
                        sdwan_mem_active = false;
                    }
                    if let Some(rt) = route.take() {
                        doc.static_routes.push(rt);
                    }
                    if let Some(sc) = sched.take() {
                        doc.schedules.push(sc);
                    }
                    if let Some(g) = ike.take() {
                        doc.ike_gateways.push(g);
                    }
                    if let Some(t) = ipsec.take() {
                        doc.ipsec_tunnels.push(t);
                    }
                    if let Some(p) = pgrp.take() {
                        doc.profile_groups.push(p);
                    }
                    current_raw_name = None;
                }

                if toks[0] == "end" {
                    stack.pop();
                    if stack.is_empty() {
                        current_raw_name = None;
                    }
                }
            }
            _ => {}
        }
    }

    for z in &doc.zones {
        for ifn in &z.interfaces {
            if let Some(iface) = doc
                .interfaces
                .iter_mut()
                .find(|i| i.name == *ifn && i.zone.is_none())
            {
                iface.zone = Some(z.name.clone());
            }
        }
    }

    crate::builtins::materialize_builtin_services(&mut doc);
    Ok(doc)
}

fn upsert_address(doc: &mut PolicyDocument, obj: AddressObject) {
    if let Some(existing) = doc.addresses.iter_mut().find(|a| a.name == obj.name) {
        *existing = obj;
    } else {
        doc.addresses.push(obj);
    }
}

fn upsert_address_group(doc: &mut PolicyDocument, grp: AddressGroup) {
    if let Some(existing) = doc.address_groups.iter_mut().find(|g| g.name == grp.name) {
        for m in grp.members {
            if !existing.members.contains(&m) {
                existing.members.push(m);
            }
        }
        if grp.description.is_some() {
            existing.description = grp.description;
        }
    } else {
        doc.address_groups.push(grp);
    }
}

fn upsert_service(doc: &mut PolicyDocument, svc: ServiceObject) {
    if let Some(existing) = doc.services.iter_mut().find(|s| s.name == svc.name) {
        *existing = svc;
    } else {
        doc.services.push(svc);
    }
}

fn upsert_service_group(doc: &mut PolicyDocument, grp: ServiceGroup) {
    if let Some(existing) = doc.service_groups.iter_mut().find(|g| g.name == grp.name) {
        for m in grp.members {
            if !existing.members.contains(&m) {
                existing.members.push(m);
            }
        }
        if grp.description.is_some() {
            existing.description = grp.description;
        }
    } else {
        doc.service_groups.push(grp);
    }
}

fn upsert_interface(doc: &mut PolicyDocument, iface: NetworkInterface) {
    if let Some(existing) = doc.interfaces.iter_mut().find(|i| i.name == iface.name) {
        if iface.ip.is_some() {
            existing.ip = iface.ip;
        }
        if iface.vlan_id.is_some() {
            existing.vlan_id = iface.vlan_id;
        }
        if iface.parent.is_some() {
            existing.parent = iface.parent;
        }
        if iface.zone.is_some() {
            existing.zone = iface.zone;
        }
        if iface.role.is_some() {
            existing.role = iface.role;
        }
        if iface.description.is_some() {
            existing.description = iface.description;
        }
    } else {
        doc.interfaces.push(iface);
    }
}

fn upsert_zone(doc: &mut PolicyDocument, zone: SecurityZone) {
    if let Some(existing) = doc.zones.iter_mut().find(|z| z.name == zone.name) {
        for iface in zone.interfaces {
            if !existing.interfaces.contains(&iface) {
                existing.interfaces.push(iface);
            }
        }
        if zone.description.is_some() {
            existing.description = zone.description;
        }
    } else {
        doc.zones.push(zone);
    }
}

fn normalize_zone(z: &str) -> String {
    if z.eq_ignore_ascii_case("any") || z.eq_ignore_ascii_case("all") {
        "any".into()
    } else {
        PolicyDocument::sanitize_name(z)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fortigate_cidr_vips_policy_nat_and_types() {
        let sample = r#"
#config-version=FG100F-7.4.12-FW-build2902-260505:opmode=0:vdom=0
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.252
        set role wan
    next
end
config system zone
    edit "untrust"
        set interface "wan1"
    next
end
config firewall address
    edit "Corp_Users"
        set subnet 10.0.0.0 255.255.255.0
    next
    edit "India"
        set type geography
        set country "IN"
    next
    edit "AP1"
        set type mac
        set macaddr "aa:bb:cc:dd:ee:ff"
    next
    edit "Wild_FQDN"
        set type fqdn
        set fqdn "*.example.com"
    next
end
config firewall service custom
    edit "DNS_BOTH"
        set tcp-portrange 53
        set udp-portrange 53
    next
end
config firewall vip
    edit "VIP_Web"
        set extip 203.0.113.10
        set mappedip "10.1.1.10"
        set extintf "wan1"
        set portforward enable
        set extport 8443
        set mappedport 443
    next
end
config firewall ippool
    edit "OUT_POOL"
        set startip 203.0.113.20
        set endip 203.0.113.20
    next
end
config firewall policy
    edit 1
        set name "Allow_Out"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "Corp_Users"
        set dstaddr "India"
        set action accept
        set service "DNS_BOTH"
        set nat enable
        set ippool enable
        set poolname "OUT_POOL"
        set comments "multi
line comment"
    next
end
"#;
        let doc = parse_fortinet(sample).unwrap();
        assert_eq!(doc.interfaces.len(), 1);
        assert_eq!(doc.interfaces[0].ip.as_deref(), Some("203.0.113.2/30"));
        assert_eq!(doc.zones.len(), 1);
        // 4 addresses + VIP ext + VIP mapped + ippool = 7
        assert_eq!(doc.addresses.len(), 7);
        assert_eq!(
            doc.addresses[0].value,
            AddressValue::IpNetmask {
                value: "10.0.0.0/24".into()
            }
        );
        assert_eq!(
            doc.addresses[1].value,
            AddressValue::Country { code: "IN".into() }
        );
        assert!(matches!(doc.addresses[2].value, AddressValue::Mac { .. }));
        assert_eq!(doc.services.len(), 2); // DNS_BOTH + svc_vip_VIP_Web
        assert_eq!(doc.security_rules.len(), 1);
        assert!(doc.security_rules[0].nat_enabled);
        // 1 VIP DNAT + 1 policy SNAT (NOT a bogus ippool any->any SNAT)
        assert_eq!(doc.nat_rules.len(), 2);
        assert_eq!(doc.nat_rules[0].nat_type, NatType::Destination);
        assert_eq!(doc.nat_rules[0].translated_port.as_deref(), Some("443"));
        assert_eq!(doc.nat_rules[1].nat_type, NatType::Source);
        assert_eq!(
            doc.nat_rules[1].translated_source.as_deref(),
            Some("OUT_POOL")
        );
    }
}
