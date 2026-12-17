use interstellar_emit::{emit_panos_xml, validate_document};
use interstellar_parse::{parse_file, DetectedVendor};
use std::path::Path;

#[test]
fn parses_and_validates_realworld_fixtures_for_all_vendors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/realworld");

    let fg = parse_file(
        &root.join("fortinet/fortigate_full_backup.conf"),
        Some(DetectedVendor::Fortinet),
    )
    .unwrap();
    assert!(!fg.addresses.is_empty());
    assert!(!fg.security_rules.is_empty());
    assert!(validate_document(&fg).ok());

    let asa_scrubbed = parse_file(
        &root.join("cisco/asa_9.1_running_config.cfg"),
        Some(DetectedVendor::Cisco),
    )
    .unwrap();
    assert!(!asa_scrubbed.addresses.is_empty());
    assert_eq!(asa_scrubbed.nat_rules.len(), 3);

    let asa = parse_file(
        &root.join("cisco/batfish_asa_nat_twice_static.cfg"),
        Some(DetectedVendor::Cisco),
    )
    .unwrap();
    assert!(!asa.addresses.is_empty());
    assert!(!asa.nat_rules.is_empty());
    assert!(validate_document(&asa).ok());

    let asa_filters = parse_file(
        &root.join("cisco/batfish_asa_filters.cfg"),
        Some(DetectedVendor::Cisco),
    )
    .unwrap();
    assert!(!asa_filters.security_rules.is_empty());
    assert!(validate_document(&asa_filters).ok());

    let cp_acc = parse_file(
        &root.join("checkpoint/show-access-rulebase.json"),
        Some(DetectedVendor::Checkpoint),
    )
    .unwrap();
    assert!(!cp_acc.security_rules.is_empty());
    assert!(validate_document(&cp_acc).ok());

    let cp_nat = parse_file(
        &root.join("checkpoint/show-nat-rulebase.json"),
        Some(DetectedVendor::Checkpoint),
    )
    .unwrap();
    assert!(!cp_nat.nat_rules.is_empty());
    assert!(validate_document(&cp_nat).ok());

    let junos = parse_file(
        &root.join("junos/srx_junos_12.1_full.conf"),
        Some(DetectedVendor::Juniper),
    )
    .unwrap();
    assert!(!junos.zones.is_empty());
    assert!(!junos.security_rules.is_empty());
    assert!(validate_document(&junos).ok());

    let pan = parse_file(
        &root.join("panos/panorama_10.0_merger.xml"),
        Some(DetectedVendor::Panos),
    )
    .unwrap();
    assert!(!pan.addresses.is_empty());
    assert!(!pan.security_rules.is_empty());
    assert!(validate_document(&pan).ok());
    let xml = emit_panos_xml(&pan);
    assert!(xml.contains("<config"));

    let iron = parse_file(
        &root.join("panos/iron_skillet_panos_v11_full.xml"),
        Some(DetectedVendor::Panos),
    )
    .unwrap();
    assert_eq!(iron.security_rules.len(), 2);
    assert!(validate_document(&iron).ok());
}
