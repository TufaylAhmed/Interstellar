//! Vendor-neutral intermediate representation for firewall policy conversion.

pub mod net;
pub mod project;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vendor {
    Fortinet,
    Cisco,
    Checkpoint,
    Panos,
    Juniper,
    Unknown,
}

impl Vendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fortinet => "fortinet",
            Self::Cisco => "cisco",
            Self::Checkpoint => "checkpoint",
            Self::Panos => "panos",
            Self::Juniper => "juniper",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AddressValue {
    IpNetmask { value: String },
    IpRange { from: String, to: String },
    Fqdn { value: String },
    IpWildcard { ip: String, mask: String },
    Country { code: String },
    Mac { value: String },
    Dynamic { sub_type: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressObject {
    pub name: String,
    pub value: AddressValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associated_interface: Option<String>,
}

impl Default for AddressObject {
    fn default() -> Self {
        Self {
            name: String::new(),
            value: AddressValue::IpNetmask {
                value: "0.0.0.0/0".into(),
            },
            description: None,
            tags: Vec::new(),
            associated_interface: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressGroup {
    pub name: String,
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceValue {
    Tcp {
        port: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_port: Option<String>,
    },
    Udp {
        port: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_port: Option<String>,
    },
    TcpUdp {
        port: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_port: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_port: Option<String>,
    },
    Icmp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icmp_type: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icmp_code: Option<u8>,
    },
    Protocol {
        protocol: u8,
    },
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceObject {
    pub name: String,
    pub value: ServiceValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for ServiceObject {
    fn default() -> Self {
        Self {
            name: String::new(),
            value: ServiceValue::Any,
            description: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceGroup {
    pub name: String,
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
    Drop,
    ResetClient,
    ResetServer,
    ResetBoth,
}

impl RuleAction {
    pub fn as_panos(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Drop => "drop",
            Self::ResetClient => "reset-client",
            Self::ResetServer => "reset-server",
            Self::ResetBoth => "reset-both",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityRule {
    pub name: String,
    #[serde(default = "default_any")]
    pub from_zones: Vec<String>,
    #[serde(default = "default_any")]
    pub to_zones: Vec<String>,
    #[serde(default = "default_any")]
    pub source: Vec<String>,
    #[serde(default = "default_any")]
    pub destination: Vec<String>,
    #[serde(default = "default_any_app")]
    pub application: Vec<String>,
    #[serde(default = "default_any")]
    pub service: Vec<String>,
    pub action: RuleAction,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub log_start: bool,
    #[serde(default = "default_true")]
    pub log_end: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_group: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, String>,
    #[serde(default)]
    pub source_negate: bool,
    #[serde(default)]
    pub destination_negate: bool,
    #[serde(default)]
    pub service_negate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_users: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub internet_services: Vec<String>,
    #[serde(default)]
    pub nat_enabled: bool,
}

impl Default for SecurityRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            from_zones: default_any(),
            to_zones: default_any(),
            source: default_any(),
            destination: default_any(),
            application: default_any_app(),
            service: default_any(),
            action: RuleAction::Deny,
            disabled: false,
            log_start: false,
            log_end: true,
            description: None,
            tags: Vec::new(),
            profile_group: None,
            profiles: BTreeMap::new(),
            source_negate: false,
            destination_negate: false,
            service_negate: false,
            source_users: Vec::new(),
            schedule: None,
            internet_services: Vec::new(),
            nat_enabled: false,
        }
    }
}

fn default_any() -> Vec<String> {
    vec!["any".into()]
}
fn default_any_app() -> Vec<String> {
    vec!["any".into()]
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    Source,
    Destination,
    Static,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    pub name: String,
    pub nat_type: NatType,
    #[serde(default = "default_any")]
    pub from_zones: Vec<String>,
    #[serde(default = "default_any")]
    pub to_zones: Vec<String>,
    #[serde(default = "default_any")]
    pub source: Vec<String>,
    #[serde(default = "default_any")]
    pub destination: Vec<String>,
    #[serde(default = "default_any")]
    pub service: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_service: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_translation_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

impl Default for NatRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            nat_type: NatType::Source,
            from_zones: default_any(),
            to_zones: default_any(),
            source: default_any(),
            destination: default_any(),
            service: default_any(),
            translated_source: None,
            translated_destination: None,
            translated_service: None,
            disabled: false,
            description: None,
            source_translation_interface: None,
            original_port: None,
            translated_port: None,
            protocol: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkeGateway {
    pub name: String,
    pub peer_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<String>,
    #[serde(default = "default_ike_version")]
    pub ike_version: String,
}

fn default_ike_version() -> String {
    "ikev2".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecTunnel {
    pub name: String,
    pub ike_gateway: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityProfileGroup {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spyware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_filtering: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_blocking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildfire: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityZone {
    pub name: String,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleObject {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub days: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub vendor: Vendor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    #[serde(default)]
    pub addresses: Vec<AddressObject>,
    #[serde(default)]
    pub address_groups: Vec<AddressGroup>,
    #[serde(default)]
    pub services: Vec<ServiceObject>,
    #[serde(default)]
    pub service_groups: Vec<ServiceGroup>,
    #[serde(default)]
    pub security_rules: Vec<SecurityRule>,
    #[serde(default)]
    pub nat_rules: Vec<NatRule>,
    #[serde(default)]
    pub ike_gateways: Vec<IkeGateway>,
    #[serde(default)]
    pub ipsec_tunnels: Vec<IpsecTunnel>,
    #[serde(default)]
    pub profile_groups: Vec<SecurityProfileGroup>,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
    #[serde(default)]
    pub zones: Vec<SecurityZone>,
    #[serde(default)]
    pub static_routes: Vec<StaticRoute>,
    #[serde(default)]
    pub schedules: Vec<ScheduleObject>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl Default for Vendor {
    fn default() -> Self {
        Self::Unknown
    }
}

impl PolicyDocument {
    pub fn new(vendor: Vendor) -> Self {
        Self {
            vendor,
            ..Default::default()
        }
    }

    pub fn sanitize_name(name: &str) -> String {
        Self::sanitize_name_max(name, 63)
    }

    /// Sanitize an object/rule name to safe ASCII characters and cap length at `max_len`.
    pub fn sanitize_name_max(name: &str, max_len: usize) -> String {
        let mut out = String::with_capacity(name.len());
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                out.push(ch);
            } else if ch == ' ' || ch == '/' {
                out.push('_');
            }
        }
        if out.is_empty() {
            out = "unnamed".into();
        } else if out
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            out = format!("n_{out}");
        }
        if max_len > 0 && out.len() > max_len {
            out.truncate(max_len);
        }
        out
    }

    /// Ensure all object and rule names fit within `max_len` and are unique within their
    /// namespaces, disambiguating duplicates with `_2`, `_3`, ... and updating references.
    pub fn normalize_names(&mut self, max_len: usize) -> Vec<(String, String)> {
        let mut renames = Vec::new();
        let mut addr_renames: HashMap<String, String> = HashMap::new();
        let mut svc_renames: HashMap<String, String> = HashMap::new();

        // Address + AddressGroup share a namespace
        let mut used_addr: HashSet<String> = HashSet::new();
        for a in &mut self.addresses {
            let old = a.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_addr, max_len);
            if unique != old {
                renames.push((old.clone(), unique.clone()));
                addr_renames.entry(old).or_insert_with(|| unique.clone());
                a.name = unique;
            }
        }
        for g in &mut self.address_groups {
            let old = g.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_addr, max_len);
            if unique != old {
                renames.push((old.clone(), unique.clone()));
                addr_renames.entry(old).or_insert_with(|| unique.clone());
                g.name = unique;
            }
        }

        // Service + ServiceGroup share a namespace
        let mut used_svc: HashSet<String> = HashSet::new();
        for s in &mut self.services {
            let old = s.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_svc, max_len);
            if unique != old {
                renames.push((old.clone(), unique.clone()));
                svc_renames.entry(old).or_insert_with(|| unique.clone());
                s.name = unique;
            }
        }
        for g in &mut self.service_groups {
            let old = g.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_svc, max_len);
            if unique != old {
                renames.push((old.clone(), unique.clone()));
                svc_renames.entry(old).or_insert_with(|| unique.clone());
                g.name = unique;
            }
        }

        // Security rules
        let mut used_rules: HashSet<String> = HashSet::new();
        for r in &mut self.security_rules {
            let old = r.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_rules, max_len);
            if unique != old {
                renames.push((old, unique.clone()));
                r.name = unique;
            }
        }

        // NAT rules
        let mut used_nat: HashSet<String> = HashSet::new();
        for n in &mut self.nat_rules {
            let old = n.name.clone();
            let base = Self::sanitize_name_max(&old, max_len);
            let unique = alloc_unique(&base, &mut used_nat, max_len);
            if unique != old {
                renames.push((old, unique.clone()));
                n.name = unique;
            }
        }

        if !addr_renames.is_empty() {
            for g in &mut self.address_groups {
                rewrite_refs(&mut g.members, &addr_renames);
            }
            for r in &mut self.security_rules {
                rewrite_refs(&mut r.source, &addr_renames);
                rewrite_refs(&mut r.destination, &addr_renames);
            }
            for n in &mut self.nat_rules {
                rewrite_refs(&mut n.source, &addr_renames);
                rewrite_refs(&mut n.destination, &addr_renames);
                if let Some(ref mut ts) = n.translated_source {
                    if let Some(mapped) = addr_renames.get(ts) {
                        *ts = mapped.clone();
                    }
                }
                if let Some(ref mut td) = n.translated_destination {
                    if let Some(mapped) = addr_renames.get(td) {
                        *td = mapped.clone();
                    }
                }
            }
        }

        if !svc_renames.is_empty() {
            for g in &mut self.service_groups {
                rewrite_refs(&mut g.members, &svc_renames);
            }
            for r in &mut self.security_rules {
                rewrite_refs(&mut r.service, &svc_renames);
            }
            for n in &mut self.nat_rules {
                rewrite_refs(&mut n.service, &svc_renames);
            }
        }

        renames
    }

    /// Merge another `PolicyDocument` into `self` safely without cross-wiring colliding names.
    /// Objects with matching name and definition are deduplicated; objects with matching name
    /// but conflicting definitions are renamed (`<name>_2`, max 63 chars) and all references in
    /// `other` are rewritten before appending.
    pub fn merge(&mut self, mut other: PolicyDocument) {
        let mut used_addr: HashSet<String> = self
            .addresses
            .iter()
            .map(|a| a.name.clone())
            .chain(self.address_groups.iter().map(|g| g.name.clone()))
            .collect();
        let existing_addrs: HashMap<String, AddressValue> = self
            .addresses
            .iter()
            .map(|a| (a.name.clone(), a.value.clone()))
            .collect();
        let existing_addr_groups: HashMap<String, Vec<String>> = self
            .address_groups
            .iter()
            .map(|g| (g.name.clone(), g.members.clone()))
            .collect();

        let mut addr_renames: HashMap<String, String> = HashMap::new();
        let mut keep_addrs = Vec::with_capacity(other.addresses.len());
        for mut a in other.addresses {
            if let Some(ev) = existing_addrs.get(&a.name) {
                if ev == &a.value {
                    continue;
                }
            }
            if used_addr.contains(&a.name) {
                let old = a.name.clone();
                let base = Self::sanitize_name_max(&old, 63);
                let unique = alloc_unique(&base, &mut used_addr, 63);
                self.warnings.push(format!(
                    "merge: renamed colliding address '{}' -> '{}'",
                    old, unique
                ));
                addr_renames.insert(old, unique.clone());
                a.name = unique;
            } else {
                used_addr.insert(a.name.clone());
            }
            keep_addrs.push(a);
        }

        let mut keep_addr_groups = Vec::with_capacity(other.address_groups.len());
        for mut g in other.address_groups {
            if !addr_renames.is_empty() {
                rewrite_refs(&mut g.members, &addr_renames);
            }
            if let Some(em) = existing_addr_groups.get(&g.name) {
                if em == &g.members {
                    continue;
                }
            }
            if used_addr.contains(&g.name) {
                let old = g.name.clone();
                let base = Self::sanitize_name_max(&old, 63);
                let unique = alloc_unique(&base, &mut used_addr, 63);
                self.warnings.push(format!(
                    "merge: renamed colliding address-group '{}' -> '{}'",
                    old, unique
                ));
                addr_renames.insert(old, unique.clone());
                g.name = unique;
            } else {
                used_addr.insert(g.name.clone());
            }
            keep_addr_groups.push(g);
        }
        if !addr_renames.is_empty() {
            for g in &mut keep_addr_groups {
                rewrite_refs(&mut g.members, &addr_renames);
            }
        }

        let mut used_svc: HashSet<String> = self
            .services
            .iter()
            .map(|s| s.name.clone())
            .chain(self.service_groups.iter().map(|g| g.name.clone()))
            .collect();
        let existing_svcs: HashMap<String, ServiceValue> = self
            .services
            .iter()
            .map(|s| (s.name.clone(), s.value.clone()))
            .collect();
        let existing_svc_groups: HashMap<String, Vec<String>> = self
            .service_groups
            .iter()
            .map(|g| (g.name.clone(), g.members.clone()))
            .collect();

        let mut svc_renames: HashMap<String, String> = HashMap::new();
        let mut keep_svcs = Vec::with_capacity(other.services.len());
        for mut s in other.services {
            if let Some(ev) = existing_svcs.get(&s.name) {
                if ev == &s.value {
                    continue;
                }
            }
            if used_svc.contains(&s.name) {
                let old = s.name.clone();
                let base = Self::sanitize_name_max(&old, 63);
                let unique = alloc_unique(&base, &mut used_svc, 63);
                self.warnings.push(format!(
                    "merge: renamed colliding service '{}' -> '{}'",
                    old, unique
                ));
                svc_renames.insert(old, unique.clone());
                s.name = unique;
            } else {
                used_svc.insert(s.name.clone());
            }
            keep_svcs.push(s);
        }

        let mut keep_svc_groups = Vec::with_capacity(other.service_groups.len());
        for mut g in other.service_groups {
            if !svc_renames.is_empty() {
                rewrite_refs(&mut g.members, &svc_renames);
            }
            if let Some(em) = existing_svc_groups.get(&g.name) {
                if em == &g.members {
                    continue;
                }
            }
            if used_svc.contains(&g.name) {
                let old = g.name.clone();
                let base = Self::sanitize_name_max(&old, 63);
                let unique = alloc_unique(&base, &mut used_svc, 63);
                self.warnings.push(format!(
                    "merge: renamed colliding service-group '{}' -> '{}'",
                    old, unique
                ));
                svc_renames.insert(old, unique.clone());
                g.name = unique;
            } else {
                used_svc.insert(g.name.clone());
            }
            keep_svc_groups.push(g);
        }
        if !svc_renames.is_empty() {
            for g in &mut keep_svc_groups {
                rewrite_refs(&mut g.members, &svc_renames);
            }
        }

        let mut used_rules: HashSet<String> =
            self.security_rules.iter().map(|r| r.name.clone()).collect();
        for r in &mut other.security_rules {
            if !addr_renames.is_empty() {
                rewrite_refs(&mut r.source, &addr_renames);
                rewrite_refs(&mut r.destination, &addr_renames);
            }
            if !svc_renames.is_empty() {
                rewrite_refs(&mut r.service, &svc_renames);
            }
            if used_rules.contains(&r.name) {
                let base = Self::sanitize_name_max(&r.name, 63);
                r.name = alloc_unique(&base, &mut used_rules, 63);
            } else {
                used_rules.insert(r.name.clone());
            }
        }

        let mut used_nat: HashSet<String> =
            self.nat_rules.iter().map(|n| n.name.clone()).collect();
        for n in &mut other.nat_rules {
            if !addr_renames.is_empty() {
                rewrite_refs(&mut n.source, &addr_renames);
                rewrite_refs(&mut n.destination, &addr_renames);
                if let Some(ref mut ts) = n.translated_source {
                    if let Some(mapped) = addr_renames.get(ts) {
                        *ts = mapped.clone();
                    }
                }
                if let Some(ref mut td) = n.translated_destination {
                    if let Some(mapped) = addr_renames.get(td) {
                        *td = mapped.clone();
                    }
                }
            }
            if !svc_renames.is_empty() {
                rewrite_refs(&mut n.service, &svc_renames);
            }
            if used_nat.contains(&n.name) {
                let base = Self::sanitize_name_max(&n.name, 63);
                n.name = alloc_unique(&base, &mut used_nat, 63);
            } else {
                used_nat.insert(n.name.clone());
            }
        }

        let mut used_ike: HashSet<String> =
            self.ike_gateways.iter().map(|g| g.name.clone()).collect();
        let mut ike_renames: HashMap<String, String> = HashMap::new();
        for g in &mut other.ike_gateways {
            if used_ike.contains(&g.name) {
                let old = g.name.clone();
                let base = Self::sanitize_name_max(&old, 63);
                let unique = alloc_unique(&base, &mut used_ike, 63);
                ike_renames.insert(old, unique.clone());
                g.name = unique;
            } else {
                used_ike.insert(g.name.clone());
            }
        }
        let mut used_tun: HashSet<String> =
            self.ipsec_tunnels.iter().map(|t| t.name.clone()).collect();
        for t in &mut other.ipsec_tunnels {
            if let Some(mapped) = ike_renames.get(&t.ike_gateway) {
                t.ike_gateway = mapped.clone();
            }
            if used_tun.contains(&t.name) {
                let base = Self::sanitize_name_max(&t.name, 63);
                t.name = alloc_unique(&base, &mut used_tun, 63);
            } else {
                used_tun.insert(t.name.clone());
            }
        }

        let existing_zones: HashMap<String, usize> = self
            .zones
            .iter()
            .enumerate()
            .map(|(i, z)| (z.name.clone(), i))
            .collect();
        for z in other.zones {
            if let Some(&idx) = existing_zones.get(&z.name) {
                for iface in z.interfaces {
                    if !self.zones[idx].interfaces.contains(&iface) {
                        self.zones[idx].interfaces.push(iface);
                    }
                }
            } else {
                self.zones.push(z);
            }
        }

        let existing_ifaces: HashSet<(String, Option<String>)> = self
            .interfaces
            .iter()
            .map(|i| (i.name.clone(), i.ip.clone()))
            .collect();
        for i in other.interfaces {
            if !existing_ifaces.contains(&(i.name.clone(), i.ip.clone())) {
                self.interfaces.push(i);
            }
        }

        let existing_routes: HashSet<(String, Option<String>, Option<String>)> = self
            .static_routes
            .iter()
            .map(|r| (r.destination.clone(), r.gateway.clone(), r.interface.clone()))
            .collect();
        for r in other.static_routes {
            if !existing_routes.contains(&(
                r.destination.clone(),
                r.gateway.clone(),
                r.interface.clone(),
            )) {
                self.static_routes.push(r);
            }
        }

        let existing_scheds: HashSet<String> =
            self.schedules.iter().map(|s| s.name.clone()).collect();
        for s in other.schedules {
            if !existing_scheds.contains(&s.name) {
                self.schedules.push(s);
            }
        }

        let existing_profiles: HashSet<String> =
            self.profile_groups.iter().map(|p| p.name.clone()).collect();
        for p in other.profile_groups {
            if !existing_profiles.contains(&p.name) {
                self.profile_groups.push(p);
            }
        }

        self.addresses.extend(keep_addrs);
        self.address_groups.extend(keep_addr_groups);
        self.services.extend(keep_svcs);
        self.service_groups.extend(keep_svc_groups);
        self.security_rules.extend(other.security_rules);
        self.nat_rules.extend(other.nat_rules);
        self.ike_gateways.extend(other.ike_gateways);
        self.ipsec_tunnels.extend(other.ipsec_tunnels);
        self.warnings.extend(other.warnings);
        if self.source_name.is_none() {
            self.source_name = other.source_name;
        }
        if self.source_version.is_none() {
            self.source_version = other.source_version;
        }
    }

    pub fn summary(&self) -> DocumentSummary {
        DocumentSummary {
            vendor: self.vendor,
            addresses: self.addresses.len(),
            address_groups: self.address_groups.len(),
            services: self.services.len(),
            service_groups: self.service_groups.len(),
            security_rules: self.security_rules.len(),
            nat_rules: self.nat_rules.len(),
            ike_gateways: self.ike_gateways.len(),
            ipsec_tunnels: self.ipsec_tunnels.len(),
            profile_groups: self.profile_groups.len(),
            interfaces: self.interfaces.len(),
            zones: self.zones.len(),
            static_routes: self.static_routes.len(),
            schedules: self.schedules.len(),
            warnings: self.warnings.len(),
        }
    }
}

fn alloc_unique(base: &str, used: &mut HashSet<String>, max_len: usize) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let suffix = format!("_{n}");
        let mut candidate = base.to_string();
        if max_len > suffix.len() && candidate.len() + suffix.len() > max_len {
            candidate.truncate(max_len - suffix.len());
        }
        candidate.push_str(&suffix);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn rewrite_refs(list: &mut [String], map: &HashMap<String, String>) {
    for item in list.iter_mut() {
        if let Some(mapped) = map.get(item) {
            *item = mapped.clone();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentSummary {
    pub vendor: Vendor,
    pub addresses: usize,
    pub address_groups: usize,
    pub services: usize,
    pub service_groups: usize,
    pub security_rules: usize,
    pub nat_rules: usize,
    pub ike_gateways: usize,
    pub ipsec_tunnels: usize,
    pub profile_groups: usize,
    #[serde(default)]
    pub interfaces: usize,
    #[serde(default)]
    pub zones: usize,
    #[serde(default)]
    pub static_routes: usize,
    #[serde(default)]
    pub schedules: usize,
    pub warnings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ValidationReport {
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count()
    }

    pub fn ok(&self) -> bool {
        self.error_count() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_enforces_63_chars_and_normalizes_collisions() {
        let long = "a".repeat(80);
        assert_eq!(PolicyDocument::sanitize_name(&long).len(), 63);

        let mut doc = PolicyDocument::new(Vendor::Fortinet);
        doc.addresses.push(AddressObject {
            name: "dup_addr".into(),
            ..Default::default()
        });
        doc.addresses.push(AddressObject {
            name: "dup_addr".into(),
            ..Default::default()
        });
        doc.addresses.push(AddressObject {
            name: long.clone(),
            ..Default::default()
        });
        let renames = doc.normalize_names(63);
        assert!(!renames.is_empty());
        assert_eq!(doc.addresses[0].name, "dup_addr");
        assert_eq!(doc.addresses[1].name, "dup_addr_2");
        assert_eq!(doc.addresses[2].name.len(), 63);
    }
}
