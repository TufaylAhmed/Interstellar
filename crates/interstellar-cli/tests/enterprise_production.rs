use interstellar_emit::{emit_panos_xml, emit_set_commands, validate_document};
use interstellar_ir::project::{load_project, save_project, update_project};
use interstellar_ir::{
    AddressObject, AddressValue, NatRule, NatType, PolicyDocument, RuleAction, SecurityRule,
    ServiceObject, ServiceValue, Vendor,
};
use interstellar_parse::{parse_file, parse_panos, DetectedVendor};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("interstellar_ent_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scenario_1_resilient_byte_decoding_via_parse_file() {
    let dir = temp_test_dir("decode");
    let cfg = "#config-version=FG100F-7.4\nconfig firewall address\n    edit \"Web_App\"\n        set subnet 10.10.10.10 255.255.255.255\n        set comment \"café prod\"\n    next\nend\n";

    // UTF-8 BOM
    let p_bom = dir.join("utf8_bom.conf");
    let mut b_bom = vec![0xEFu8, 0xBB, 0xBF];
    b_bom.extend_from_slice(cfg.as_bytes());
    fs::write(&p_bom, &b_bom).unwrap();
    let d1 = parse_file(&p_bom, Some(DetectedVendor::Fortinet)).unwrap();
    assert_eq!(d1.addresses.len(), 1);
    assert!(validate_document(&d1).ok());

    // UTF-16LE BOM
    let p_le = dir.join("utf16le.conf");
    let mut b_le = vec![0xFFu8, 0xFE];
    for u in cfg.encode_utf16() {
        b_le.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&p_le, &b_le).unwrap();
    let d2 = parse_file(&p_le, Some(DetectedVendor::Fortinet)).unwrap();
    assert_eq!(d2.addresses.len(), 1);
    assert!(validate_document(&d2).ok());

    // UTF-16BE BOM
    let p_be = dir.join("utf16be.conf");
    let mut b_be = vec![0xFEu8, 0xFF];
    for u in cfg.encode_utf16() {
        b_be.extend_from_slice(&u.to_be_bytes());
    }
    fs::write(&p_be, &b_be).unwrap();
    let d3 = parse_file(&p_be, Some(DetectedVendor::Fortinet)).unwrap();
    assert_eq!(d3.addresses.len(), 1);
    assert!(validate_document(&d3).ok());

    // Windows-1252 / Latin-1 bytes
    let p_latin = dir.join("latin1.conf");
    let latin_bytes = b"#config-version=FG100F-7.4\nconfig firewall address\n    edit \"Web_App\"\n        set subnet 10.10.10.10 255.255.255.255\n        set comment \"caf\xE9 \x93prod\x94\"\n    next\nend\n";
    fs::write(&p_latin, latin_bytes).unwrap();
    let d4 = parse_file(&p_latin, Some(DetectedVendor::Fortinet)).unwrap();
    assert_eq!(d4.addresses.len(), 1);
    assert!(d4.addresses[0]
        .description
        .as_deref()
        .unwrap()
        .contains("café"));
    assert!(validate_document(&d4).ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scenario_2_multiconfig_merge_prevents_cross_wiring() {
    let mut fw_a = PolicyDocument::new(Vendor::Fortinet);
    fw_a.addresses.push(AddressObject {
        name: "Web".into(),
        value: AddressValue::IpNetmask {
            value: "10.1.1.10/32".into(),
        },
        ..Default::default()
    });
    fw_a.addresses.push(AddressObject {
        name: "DNS_Server".into(),
        value: AddressValue::IpNetmask {
            value: "1.1.1.1/32".into(),
        },
        ..Default::default()
    });
    fw_a.services.push(ServiceObject {
        name: "App".into(),
        value: ServiceValue::Tcp {
            port: "8080".into(),
            source_port: None,
        },
        ..Default::default()
    });
    fw_a.security_rules.push(SecurityRule {
        name: "Allow_Web".into(),
        from_zones: vec!["untrust".into()],
        to_zones: vec!["dmz".into()],
        source: vec!["any".into()],
        destination: vec!["Web".into()],
        service: vec!["App".into()],
        action: RuleAction::Allow,
        ..Default::default()
    });

    let mut fw_b = PolicyDocument::new(Vendor::Fortinet);
    fw_b.addresses.push(AddressObject {
        name: "Web".into(),
        value: AddressValue::IpNetmask {
            value: "10.2.2.20/32".into(),
        },
        ..Default::default()
    });
    fw_b.addresses.push(AddressObject {
        name: "DNS_Server".into(),
        value: AddressValue::IpNetmask {
            value: "1.1.1.1/32".into(),
        },
        ..Default::default()
    });
    fw_b.services.push(ServiceObject {
        name: "App".into(),
        value: ServiceValue::Tcp {
            port: "9090".into(),
            source_port: None,
        },
        ..Default::default()
    });
    fw_b.security_rules.push(SecurityRule {
        name: "Allow_Web".into(),
        from_zones: vec!["untrust".into()],
        to_zones: vec!["dmz2".into()],
        source: vec!["any".into()],
        destination: vec!["Web".into()],
        service: vec!["App".into()],
        action: RuleAction::Allow,
        ..Default::default()
    });

    fw_a.merge(fw_b);

    let dns_count = fw_a
        .addresses
        .iter()
        .filter(|a| a.name == "DNS_Server")
        .count();
    assert_eq!(dns_count, 1, "identical shared object should deduplicate");

    let web_a = fw_a.addresses.iter().find(|a| a.name == "Web").unwrap();
    let web_b = fw_a.addresses.iter().find(|a| a.name == "Web_2").unwrap();
    assert_eq!(
        web_a.value,
        AddressValue::IpNetmask {
            value: "10.1.1.10/32".into()
        }
    );
    assert_eq!(
        web_b.value,
        AddressValue::IpNetmask {
            value: "10.2.2.20/32".into()
        }
    );

    let r_a = fw_a
        .security_rules
        .iter()
        .find(|r| r.name == "Allow_Web")
        .unwrap();
    let r_b = fw_a
        .security_rules
        .iter()
        .find(|r| r.name == "Allow_Web_2")
        .unwrap();
    assert_eq!(r_a.destination, vec!["Web"]);
    assert_eq!(r_a.service, vec!["App"]);
    assert_eq!(r_b.destination, vec!["Web_2"]);
    assert_eq!(r_b.service, vec!["App_2"]);
    assert_eq!(validate_document(&fw_a).error_count(), 0);
}

#[test]
fn scenario_3_fail_closed_emission_and_tcpudp_nat_splitting() {
    let mut doc = PolicyDocument::new(Vendor::Fortinet);
    doc.addresses.push(AddressObject {
        name: "Mac_Client".into(),
        value: AddressValue::Mac {
            value: "aa:bb:cc:dd:ee:ff".into(),
        },
        ..Default::default()
    });
    doc.addresses.push(AddressObject {
        name: "Ext_VIP".into(),
        value: AddressValue::IpNetmask {
            value: "203.0.113.10/32".into(),
        },
        ..Default::default()
    });
    doc.addresses.push(AddressObject {
        name: "Int_DNS".into(),
        value: AddressValue::IpNetmask {
            value: "10.0.0.53/32".into(),
        },
        ..Default::default()
    });
    doc.services.push(ServiceObject {
        name: "DNS_tcp".into(),
        value: ServiceValue::Tcp {
            port: "any".into(),
            source_port: None,
        },
        ..Default::default()
    });
    doc.services.push(ServiceObject {
        name: "DNS".into(),
        value: ServiceValue::TcpUdp {
            port: "53".into(),
            udp_port: Some("53".into()),
            source_port: None,
        },
        ..Default::default()
    });

    // Active Allow rule with sole MAC source -> must be forced disabled
    doc.security_rules.push(SecurityRule {
        name: "Allow_Mac".into(),
        from_zones: vec!["trust".into()],
        to_zones: vec!["untrust".into()],
        source: vec!["Mac_Client".into()],
        destination: vec!["Ext_VIP".into()],
        service: vec!["DNS".into()],
        action: RuleAction::Allow,
        disabled: false,
        ..Default::default()
    });

    // Active Allow rule with ISDB + destination any -> must be forced disabled
    doc.security_rules.push(SecurityRule {
        name: "Allow_ISDB".into(),
        from_zones: vec!["trust".into()],
        to_zones: vec!["untrust".into()],
        source: vec!["Int_DNS".into()],
        destination: vec!["any".into()],
        internet_services: vec!["Microsoft-Office365".into()],
        action: RuleAction::Allow,
        disabled: false,
        ..Default::default()
    });

    doc.nat_rules.push(NatRule {
        name: "DNAT_DNS".into(),
        nat_type: NatType::Destination,
        from_zones: vec!["untrust".into()],
        to_zones: vec!["trust".into()],
        source: vec!["any".into()],
        destination: vec!["Ext_VIP".into()],
        service: vec!["DNS".into()],
        translated_destination: Some("Int_DNS".into()),
        ..Default::default()
    });

    let xml = emit_panos_xml(&doc);
    let set_cmd = emit_set_commands(&doc);

    assert!(xml.contains("0-65535"));
    assert!(!xml.contains("<port>any</port>"));
    assert!(xml.contains("DNS_tcp_2"));
    assert!(xml.contains("DNS_udp"));
    assert!(xml.contains("DNAT_DNS_tcp"));
    assert!(xml.contains("DNAT_DNS_udp"));
    assert!(xml.contains("[REVIEW-UNMAPPED: disabled for safety]"));
    assert!(set_cmd.contains("set rulebase security rules Allow_Mac disabled yes"));
    assert!(set_cmd.contains("set rulebase security rules Allow_ISDB disabled yes"));

    // Round-trip emitted XML back into parse_panos
    let rt = parse_panos(&xml).unwrap();
    let rt_mac = rt
        .security_rules
        .iter()
        .find(|r| r.name == "Allow_Mac")
        .unwrap();
    let rt_isdb = rt
        .security_rules
        .iter()
        .find(|r| r.name == "Allow_ISDB")
        .unwrap();
    assert!(rt_mac.disabled);
    assert!(rt_isdb.disabled);
    assert!(rt_mac
        .description
        .as_deref()
        .unwrap_or("")
        .contains("[REVIEW-UNMAPPED: disabled for safety]"));
    assert_eq!(rt.nat_rules.len(), 2);
}

#[test]
fn scenario_4_builtin_services_and_realworld_parser_fixes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/realworld");

    let fg_addr = parse_file(
        &root.join("fortinet/batfish_address.conf"),
        Some(DetectedVendor::Fortinet),
    )
    .unwrap();
    assert_eq!(validate_document(&fg_addr).error_count(), 0);

    let junos_apps = parse_file(
        &root.join("junos/batfish_predefined_junos_apps.conf"),
        Some(DetectedVendor::Juniper),
    )
    .unwrap();
    let rep_apps = validate_document(&junos_apps);
    assert_eq!(rep_apps.error_count(), 0);
    assert!(
        !rep_apps
            .issues
            .iter()
            .any(|i| i.code == "MISSING_SERVICE_REF"),
        "built-in junos-* apps should be materialized: {:?}",
        rep_apps.issues
    );

    let junos_nat = parse_file(
        &root.join("junos/batfish_nat_static.conf"),
        Some(DetectedVendor::Juniper),
    )
    .unwrap();
    let rep_nat = validate_document(&junos_nat);
    assert_eq!(rep_nat.error_count(), 0);

    let pan_nat = parse_file(
        &root.join("panos/batfish_destination_nat_panorama.set"),
        Some(DetectedVendor::Panos),
    )
    .unwrap();
    assert!(!pan_nat.nat_rules.is_empty());
    assert_eq!(validate_document(&pan_nat).error_count(), 0);

    // FortiGate SD-WAN zone + member extraction and interface.zone backfill
    let sdwan_cfg = r#"
#config-version=FG100F-7.4
config system interface
    edit "wan1"
        set ip 198.51.100.2 255.255.255.252
    next
    edit "wan2"
        set ip 203.0.113.2 255.255.255.252
    next
end
config system sdwan
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "virtual-wan-link"
        next
        edit 2
            set interface "wan2"
            set zone "virtual-wan-link"
        next
    end
end
"#;
    let sdwan_doc = interstellar_parse::parse_text(sdwan_cfg, Some(DetectedVendor::Fortinet)).unwrap();
    let vwl = sdwan_doc
        .zones
        .iter()
        .find(|z| z.name == "virtual-wan-link")
        .expect("SD-WAN zone extracted");
    assert_eq!(vwl.interfaces, vec!["wan1", "wan2"]);
    assert_eq!(
        sdwan_doc
            .interfaces
            .iter()
            .find(|i| i.name == "wan1")
            .and_then(|i| i.zone.as_deref()),
        Some("virtual-wan-link")
    );
}

#[test]
fn scenario_5_atomic_project_save_and_path_traversal_rejection() {
    let dir = temp_test_dir("project");
    let mut doc = PolicyDocument::new(Vendor::Fortinet);
    doc.addresses.push(AddressObject {
        name: "Server".into(),
        value: AddressValue::IpNetmask {
            value: "10.0.1.5/32".into(),
        },
        ..Default::default()
    });

    let stored = save_project(&dir, "Enterprise Proj", doc, None, None).unwrap();
    let loaded = load_project(&dir, &stored.id).unwrap();
    assert_eq!(loaded.name, "Enterprise Proj");
    let _updated = update_project(&dir, loaded).unwrap();

    // Ensure no leftover .tmp files exist
    for entry in fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".tmp"), "leftover tmp file: {name}");
    }

    assert!(load_project(&dir, "../evil").is_err());
    assert!(load_project(&dir, "foo/bar").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scenario_6_cli_strict_flag_blocks_invalid_config_emission() {
    let bin = env!("CARGO_BIN_EXE_interstellar");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/realworld");
    let dir = temp_test_dir("cli_strict");

    // 1. Scrubbed ASA fixture has INVALID_CIDR error (`206.X.X.1`) -> strict must exit non-zero and skip write
    let bad_out = dir.join("bad.xml");
    let bad_res = Command::new(bin)
        .args([
            "convert",
            root.join("cisco/asa_9.1_running_config.cfg")
                .to_str()
                .unwrap(),
            "--output",
            bad_out.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_res.status.code(), Some(2));
    assert!(
        !bad_out.exists(),
        "strict mode must not emit output file on validation error"
    );

    // 2. Valid FortiGate fixture with --strict must exit 0 and emit XML
    let good_out = dir.join("good.xml");
    let good_res = Command::new(bin)
        .args([
            "convert",
            root.join("fortinet/fortigate_full_backup.conf")
                .to_str()
                .unwrap(),
            "--output",
            good_out.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(good_res.status.success());
    assert!(good_out.exists());

    let _ = fs::remove_dir_all(&dir);
}
