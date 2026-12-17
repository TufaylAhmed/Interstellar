//! Emit PAN-OS XML, `set`-commands, and pluggable target formats from IR; IR transforms.

mod set;
mod transform;
mod validate;
mod xml;

use interstellar_ir::PolicyDocument;

pub use set::emit_set_commands;
pub use transform::{apply_zone_map, dedup_objects, parse_zone_map, DedupReport};
pub use validate::validate_document;
pub use xml::emit_panos_xml;

/// Pluggable output target interface (PAN-OS XML, PAN-OS set, and future targets such as WiJungle `.wjbak`).
pub trait TargetEmitter {
    fn name(&self) -> &'static str;
    fn file_extension(&self) -> &'static str;
    fn emit(&self, doc: &PolicyDocument) -> String;
}

pub struct PanosXmlEmitter;

impl TargetEmitter for PanosXmlEmitter {
    fn name(&self) -> &'static str {
        "panos-xml"
    }

    fn file_extension(&self) -> &'static str {
        "xml"
    }

    fn emit(&self, doc: &PolicyDocument) -> String {
        emit_panos_xml(doc)
    }
}

pub struct PanosSetEmitter;

impl TargetEmitter for PanosSetEmitter {
    fn name(&self) -> &'static str {
        "panos-set"
    }

    fn file_extension(&self) -> &'static str {
        "set.txt"
    }

    fn emit(&self, doc: &PolicyDocument) -> String {
        emit_set_commands(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use interstellar_ir::{
        AddressObject, AddressValue, NatRule, NatType, SecurityRule, ServiceObject, ServiceValue,
        Vendor,
    };

    #[test]
    fn emits_valid_cidr_split_tcpudp_and_dual_nat() {
        let mut doc = PolicyDocument::new(Vendor::Fortinet);
        doc.addresses.push(AddressObject {
            name: "corp".into(),
            value: AddressValue::IpNetmask {
                value: "10.0.0.0/255.255.255.0".into(),
            },
            ..Default::default()
        });
        doc.addresses.push(AddressObject {
            name: "India".into(),
            value: AddressValue::Country { code: "IN".into() },
            ..Default::default()
        });
        doc.services.push(ServiceObject {
            name: "dns".into(),
            value: ServiceValue::TcpUdp {
                port: "53".into(),
                udp_port: None,
                source_port: None,
            },
            ..Default::default()
        });
        doc.security_rules.push(SecurityRule {
            name: "r1".into(),
            source: vec!["corp".into()],
            destination: vec!["India".into()],
            service: vec!["dns".into()],
            ..Default::default()
        });
        doc.nat_rules.push(NatRule {
            name: "dual1".into(),
            nat_type: NatType::Both,
            source: vec!["corp".into()],
            destination: vec!["any".into()],
            translated_source: None,
            source_translation_interface: Some("wan1".into()),
            translated_destination: Some("10.1.1.10".into()),
            translated_port: Some("443".into()),
            ..Default::default()
        });

        let xml = PanosXmlEmitter.emit(&doc);
        assert!(xml.contains("<ip-netmask>10.0.0.0/24</ip-netmask>"));
        assert!(!xml.contains("255.255.255.0"));
        assert!(xml.contains("<entry name=\"dns_tcp\">"));
        assert!(xml.contains("<entry name=\"dns_udp\">"));
        assert!(xml.contains("<entry name=\"dns\">"));
        assert!(xml.contains("<member>IN</member>"));
        assert!(xml.contains("<interface-address>"));
        assert!(xml.contains("<destination-translation>"));
        assert!(xml.contains("<translated-port>443</translated-port>"));

        let set = PanosSetEmitter.emit(&doc);
        assert!(set.contains("set address corp ip-netmask 10.0.0.0/24"));
        assert!(set.contains("set service dns_tcp protocol tcp port 53"));
        assert!(set.contains("set service dns_udp protocol udp port 53"));
        assert!(set.contains("set service-group dns members dns_tcp"));
        assert!(set.contains("destination IN"));
    }
}
