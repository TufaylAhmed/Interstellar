//! Policy analysis: unused objects, CIDR/cross-action shadow hints, broad allows, diff, reports.

mod diff;
mod report;

pub use diff::{diff_documents, DiffReport, DiffSummary, RuleChange};
pub use report::{report_html, report_markdown};

use interstellar_ir::net::cidr_to_range;
use interstellar_ir::{AddressValue, PolicyDocument, RuleAction};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub unused_addresses: Vec<String>,
    pub unused_services: Vec<String>,
    pub unused_address_groups: Vec<String>,
    pub unused_service_groups: Vec<String>,
    pub shadowed_rules: Vec<ShadowHint>,
    pub broad_allows: Vec<String>,
    pub duplicate_rules: Vec<(String, String)>,
    pub stats: AnalysisStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowHint {
    pub earlier: String,
    pub later: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisStats {
    pub total_rules: usize,
    pub allow_rules: usize,
    pub deny_rules: usize,
    pub disabled_rules: usize,
    pub nat_rules: usize,
    pub address_objects: usize,
    pub service_objects: usize,
    #[serde(default)]
    pub interfaces: usize,
    #[serde(default)]
    pub zones: usize,
    #[serde(default)]
    pub static_routes: usize,
    #[serde(default)]
    pub schedules: usize,
}

pub fn analyze(doc: &PolicyDocument) -> AnalysisReport {
    let used_addr = collect_used_addresses(doc);
    let used_svc = collect_used_services(doc);

    let unused_addresses = doc
        .addresses
        .iter()
        .map(|a| a.name.clone())
        .filter(|n| !used_addr.contains(n.as_str()))
        .collect();
    let unused_address_groups = doc
        .address_groups
        .iter()
        .map(|g| g.name.clone())
        .filter(|n| !used_addr.contains(n.as_str()))
        .collect();
    let unused_services = doc
        .services
        .iter()
        .map(|s| s.name.clone())
        .filter(|n| !used_svc.contains(n.as_str()))
        .collect();
    let unused_service_groups = doc
        .service_groups
        .iter()
        .map(|g| g.name.clone())
        .filter(|n| !used_svc.contains(n.as_str()))
        .collect();

    let shadowed_rules = find_shadow_hints(doc);
    let broad_allows = doc
        .security_rules
        .iter()
        .filter(|r| {
            !r.disabled
                && r.action == RuleAction::Allow
                && is_any(&r.source)
                && is_any(&r.destination)
                && r.internet_services.is_empty()
                && is_any(&r.service)
                && is_any(&r.application)
        })
        .map(|r| r.name.clone())
        .collect();

    let duplicate_rules = find_duplicate_rules(doc);

    let allow_rules = doc
        .security_rules
        .iter()
        .filter(|r| r.action == RuleAction::Allow)
        .count();
    let deny_rules = doc.security_rules.len().saturating_sub(allow_rules);
    let disabled_rules = doc.security_rules.iter().filter(|r| r.disabled).count();

    AnalysisReport {
        unused_addresses,
        unused_services,
        unused_address_groups,
        unused_service_groups,
        shadowed_rules,
        broad_allows,
        duplicate_rules,
        stats: AnalysisStats {
            total_rules: doc.security_rules.len(),
            allow_rules,
            deny_rules,
            disabled_rules,
            nat_rules: doc.nat_rules.len(),
            address_objects: doc.addresses.len(),
            service_objects: doc.services.len(),
            interfaces: doc.interfaces.len(),
            zones: doc.zones.len(),
            static_routes: doc.static_routes.len(),
            schedules: doc.schedules.len(),
        },
    }
}

fn is_any(v: &[String]) -> bool {
    v.iter()
        .any(|s| s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("all"))
}

fn collect_used_addresses(doc: &PolicyDocument) -> BTreeSet<&str> {
    let mut used = BTreeSet::new();
    for r in &doc.security_rules {
        for s in r.source.iter().chain(r.destination.iter()) {
            used.insert(s.as_str());
        }
    }
    for n in &doc.nat_rules {
        for s in n
            .source
            .iter()
            .chain(n.destination.iter())
            .chain(n.translated_source.iter())
            .chain(n.translated_destination.iter())
        {
            used.insert(s.as_str());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for g in &doc.address_groups {
            if used.contains(g.name.as_str()) {
                for m in &g.members {
                    if used.insert(m.as_str()) {
                        changed = true;
                    }
                }
            }
        }
    }
    used
}

fn collect_used_services(doc: &PolicyDocument) -> BTreeSet<&str> {
    let mut used = BTreeSet::new();
    for r in &doc.security_rules {
        for s in &r.service {
            used.insert(s.as_str());
        }
    }
    for n in &doc.nat_rules {
        for s in &n.service {
            used.insert(s.as_str());
        }
        if let Some(s) = &n.translated_service {
            used.insert(s.as_str());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for g in &doc.service_groups {
            if used.contains(g.name.as_str()) {
                for m in &g.members {
                    if used.insert(m.as_str()) {
                        changed = true;
                    }
                }
            }
        }
    }
    used
}

struct AddrResolver<'a> {
    ranges: HashMap<&'a str, (u32, u32)>,
    groups: HashMap<&'a str, &'a [String]>,
}

impl<'a> AddrResolver<'a> {
    fn new(doc: &'a PolicyDocument) -> Self {
        let mut ranges = HashMap::new();
        for a in &doc.addresses {
            if let AddressValue::IpNetmask { value } = &a.value {
                if let Some(r) = cidr_to_range(value) {
                    ranges.insert(a.name.as_str(), r);
                }
            }
        }
        let mut groups = HashMap::new();
        for g in &doc.address_groups {
            groups.insert(g.name.as_str(), g.members.as_slice());
        }
        Self { ranges, groups }
    }

    fn expand<'b>(&'b self, names: &'b [String]) -> Vec<&'b str> {
        let mut out = Vec::new();
        let mut visited = HashSet::new();
        let mut stack: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(members) = self.groups.get(cur) {
                for m in *members {
                    stack.push(m.as_str());
                }
            } else {
                out.push(cur);
            }
        }
        out
    }

    fn covers_addrs(&self, wider: &[String], narrower: &[String]) -> bool {
        if is_any(wider) {
            return true;
        }
        let w_items = self.expand(wider);
        let n_items = self.expand(narrower);
        if n_items.is_empty() {
            return false;
        }
        n_items.iter().all(|n| {
            if w_items.contains(n) {
                return true;
            }
            if let Some((ns, ne)) = self.ranges.get(n) {
                return w_items.iter().any(|w| {
                    self.ranges
                        .get(w)
                        .is_some_and(|(ws, we)| ws <= ns && ne <= we)
                });
            }
            false
        })
    }
}

fn find_shadow_hints(doc: &PolicyDocument) -> Vec<ShadowHint> {
    let mut hints = Vec::new();
    let resolver = AddrResolver::new(doc);
    let rules: Vec<_> = doc
        .security_rules
        .iter()
        .filter(|r| !r.disabled && !r.source_negate && !r.destination_negate)
        .collect();
    // Cap quadratic check on very large rulebases to keep analysis fast.
    let limit = rules.len().min(2000);
    for i in 0..limit {
        for j in (i + 1)..limit {
            let a = rules[i];
            let b = rules[j];
            if supersets(&resolver, a, b) {
                let note = if a.action == b.action {
                    format!("same action {:?}", a.action)
                } else {
                    format!("cross-action {:?} shadows {:?}", a.action, b.action)
                };
                hints.push(ShadowHint {
                    earlier: a.name.clone(),
                    later: b.name.clone(),
                    reason: format!(
                        "'{}' shadows '{}' (wider zones/src/dst/service, {note})",
                        a.name, b.name
                    ),
                });
            }
        }
    }
    hints
}

fn supersets(
    resolver: &AddrResolver<'_>,
    earlier: &interstellar_ir::SecurityRule,
    later: &interstellar_ir::SecurityRule,
) -> bool {
    covers_plain(&earlier.from_zones, &later.from_zones)
        && covers_plain(&earlier.to_zones, &later.to_zones)
        && resolver.covers_addrs(&earlier.source, &later.source)
        && resolver.covers_addrs(&earlier.destination, &later.destination)
        && covers_plain(&earlier.service, &later.service)
        && covers_plain(&earlier.application, &later.application)
}

fn covers_plain(wider: &[String], narrower: &[String]) -> bool {
    if is_any(wider) {
        return true;
    }
    narrower.iter().all(|n| wider.iter().any(|w| w == n))
}

fn sorted_norm(v: &[String]) -> Vec<String> {
    let mut c = v.to_vec();
    c.sort();
    c.dedup();
    c
}

fn find_duplicate_rules(doc: &PolicyDocument) -> Vec<(String, String)> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut dups = Vec::new();
    for r in &doc.security_rules {
        let key = format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}",
            sorted_norm(&r.from_zones),
            sorted_norm(&r.to_zones),
            sorted_norm(&r.source),
            sorted_norm(&r.destination),
            sorted_norm(&r.service),
            sorted_norm(&r.application),
            r.action,
            r.source_negate,
            r.destination_negate
        );
        if let Some(prev) = seen.get(&key) {
            dups.push((prev.clone(), r.name.clone()));
        } else {
            seen.insert(key, r.name.clone());
        }
    }
    dups
}

#[cfg(test)]
mod tests {
    use super::*;
    use interstellar_ir::{AddressObject, SecurityRule, Vendor};

    #[test]
    fn detects_cidr_and_cross_action_shadowing() {
        let mut doc = PolicyDocument::new(Vendor::Fortinet);
        doc.addresses.push(AddressObject {
            name: "corp_16".into(),
            value: AddressValue::IpNetmask {
                value: "10.10.0.0/16".into(),
            },
            ..Default::default()
        });
        doc.addresses.push(AddressObject {
            name: "web_24".into(),
            value: AddressValue::IpNetmask {
                value: "10.10.1.0/24".into(),
            },
            ..Default::default()
        });
        doc.addresses.push(AddressObject {
            name: "unused".into(),
            value: AddressValue::IpNetmask {
                value: "192.168.1.1/32".into(),
            },
            ..Default::default()
        });
        doc.security_rules.push(SecurityRule {
            name: "allow_corp".into(),
            source: vec!["corp_16".into()],
            action: RuleAction::Allow,
            ..Default::default()
        });
        doc.security_rules.push(SecurityRule {
            name: "deny_web".into(),
            source: vec!["web_24".into()],
            action: RuleAction::Deny,
            ..Default::default()
        });
        let report = analyze(&doc);
        assert!(report.unused_addresses.iter().any(|n| n == "unused"));
        assert_eq!(report.shadowed_rules.len(), 1);
        assert!(report.shadowed_rules[0].reason.contains("cross-action"));
    }
}
