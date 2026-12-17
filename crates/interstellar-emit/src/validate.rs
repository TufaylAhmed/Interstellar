use interstellar_ir::net::is_valid_ip_netmask;
use interstellar_ir::{
    AddressValue, PolicyDocument, Severity, ValidationIssue, ValidationReport,
};
use std::collections::BTreeSet;

pub fn validate_document(doc: &PolicyDocument) -> ValidationReport {
    let mut issues = Vec::new();
    let mut addr_names: BTreeSet<&str> = BTreeSet::new();
    let mut svc_names: BTreeSet<&str> = BTreeSet::new();

    for a in &doc.addresses {
        if a.name.len() > 63 {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "NAME_TOO_LONG".into(),
                message: format!("address '{}' exceeds PAN-OS 63-char limit ({})", a.name, a.name.len()),
                object: Some(a.name.clone()),
            });
        }
        if !addr_names.insert(a.name.as_str()) {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "DUP_ADDRESS".into(),
                message: format!("duplicate address object '{}'", a.name),
                object: Some(a.name.clone()),
            });
        }
        match &a.value {
            AddressValue::IpNetmask { value } if !is_valid_ip_netmask(value) => {
                issues.push(ValidationIssue {
                    severity: Severity::Error,
                    code: "INVALID_CIDR".into(),
                    message: format!("address '{}' has invalid CIDR/netmask '{}'", a.name, value),
                    object: Some(a.name.clone()),
                });
            }
            AddressValue::Fqdn { value } if value.contains('*') => {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "WILDCARD_FQDN".into(),
                    message: format!(
                        "address '{}' uses wildcard FQDN '{}' (PAN-OS requires URL category or EDL)",
                        a.name, value
                    ),
                    object: Some(a.name.clone()),
                });
            }
            AddressValue::Mac { .. } | AddressValue::Dynamic { .. } => {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "NON_IP_ADDRESS".into(),
                    message: format!(
                        "address '{}' is MAC/dynamic and requires manual mapping on target firewall",
                        a.name
                    ),
                    object: Some(a.name.clone()),
                });
            }
            _ => {}
        }
    }
    for g in &doc.address_groups {
        if g.name.len() > 63 {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "NAME_TOO_LONG".into(),
                message: format!("address-group '{}' exceeds PAN-OS 63-char limit", g.name),
                object: Some(g.name.clone()),
            });
        }
        if !addr_names.insert(g.name.as_str()) {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "DUP_ADDRESS_GROUP".into(),
                message: format!("address group name collides: '{}'", g.name),
                object: Some(g.name.clone()),
            });
        }
        for m in &g.members {
            if !matches!(m.to_ascii_lowercase().as_str(), "any" | "all")
                && !addr_names.contains(m.as_str())
                && !doc.address_groups.iter().any(|x| x.name == *m)
            {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "MISSING_ADDR_MEMBER".into(),
                    message: format!("address-group '{}' member '{}' not defined", g.name, m),
                    object: Some(g.name.clone()),
                });
            }
        }
    }

    for s in &doc.services {
        if s.name.len() > 63 {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "NAME_TOO_LONG".into(),
                message: format!("service '{}' exceeds PAN-OS 63-char limit", s.name),
                object: Some(s.name.clone()),
            });
        }
        if !svc_names.insert(s.name.as_str()) {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "DUP_SERVICE".into(),
                message: format!("duplicate service '{}'", s.name),
                object: Some(s.name.clone()),
            });
        }
    }
    for g in &doc.service_groups {
        if !svc_names.insert(g.name.as_str()) {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "DUP_SERVICE_GROUP".into(),
                message: format!("service group name collides: '{}'", g.name),
                object: Some(g.name.clone()),
            });
        }
    }

    let mut rule_names = BTreeSet::new();
    for r in &doc.security_rules {
        if r.name.len() > 63 {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "NAME_TOO_LONG".into(),
                message: format!("security rule '{}' exceeds PAN-OS 63-char limit", r.name),
                object: Some(r.name.clone()),
            });
        }
        if !rule_names.insert(r.name.as_str()) {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "DUP_RULE".into(),
                message: format!("duplicate security rule '{}'", r.name),
                object: Some(r.name.clone()),
            });
        }
        for s in &r.source {
            check_addr_ref(&mut issues, &addr_names, doc, s, &r.name, "source");
        }
        for d in &r.destination {
            check_addr_ref(&mut issues, &addr_names, doc, d, &r.name, "destination");
        }
        for s in &r.service {
            let sl = s.to_ascii_lowercase();
            if matches!(sl.as_str(), "any" | "all" | "application-default") {
                continue;
            }
            if !svc_names.contains(s.as_str())
                && !doc.service_groups.iter().any(|g| g.name == *s)
            {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "MISSING_SERVICE_REF".into(),
                    message: format!("rule '{}' service '{}' not defined", r.name, s),
                    object: Some(r.name.clone()),
                });
            }
        }
        if r.from_zones.is_empty() || r.to_zones.is_empty() {
            issues.push(ValidationIssue {
                severity: Severity::Error,
                code: "EMPTY_ZONE".into(),
                message: format!("rule '{}' has empty zone list", r.name),
                object: Some(r.name.clone()),
            });
        }
    }

    for n in &doc.nat_rules {
        let is_no_nat_exemption = n.disabled
            && n.description
                .as_deref()
                .is_some_and(|d| d.to_ascii_lowercase().contains("no-nat"));
        if !is_no_nat_exemption
            && n.translated_source.is_none()
            && n.translated_destination.is_none()
            && n.source_translation_interface.is_none()
        {
            issues.push(ValidationIssue {
                severity: Severity::Warning,
                code: "NAT_NO_TRANSLATION".into(),
                message: format!("NAT rule '{}' has no translation", n.name),
                object: Some(n.name.clone()),
            });
        }
    }

    if doc.addresses.is_empty()
        && doc.address_groups.is_empty()
        && doc.services.is_empty()
        && doc.service_groups.is_empty()
        && doc.security_rules.is_empty()
        && doc.nat_rules.is_empty()
        && doc.ike_gateways.is_empty()
        && doc.ipsec_tunnels.is_empty()
        && doc.profile_groups.is_empty()
        && doc.interfaces.is_empty()
        && doc.zones.is_empty()
        && doc.static_routes.is_empty()
        && doc.schedules.is_empty()
    {
        issues.push(ValidationIssue {
            severity: Severity::Error,
            code: "EMPTY_DOCUMENT".into(),
            message: "parsed document contains no firewall objects, routes, zones, or rules".into(),
            object: None,
        });
    }

    ValidationReport { issues }
}

fn check_addr_ref(
    issues: &mut Vec<ValidationIssue>,
    addr_names: &BTreeSet<&str>,
    doc: &PolicyDocument,
    name: &str,
    rule: &str,
    field: &str,
) {
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "any" | "all" | "any4" | "any6"
    ) {
        return;
    }
    if addr_names.contains(name) || doc.address_groups.iter().any(|g| g.name == name) {
        return;
    }
    issues.push(ValidationIssue {
        severity: Severity::Warning,
        code: "MISSING_ADDR_REF".into(),
        message: format!("rule '{rule}' {field} '{name}' not defined"),
        object: Some(rule.into()),
    });
}
