//! Built-in vendor service catalog materialization.
//!
//! When a rule or service-group references a well-known vendor default service
//! (e.g. FortiGate `HTTPS`/`PING`, Junos `junos-https`/`junos-dns-udp`, Check Point
//! `domain-udp`), materialize only the referenced definitions into `doc.services`
//! if not already defined. Built-in defaults already exist on the source appliance,
//! so exporting them cleanly eliminates `MISSING_SERVICE_REF` warnings on PAN-OS.

use interstellar_ir::{PolicyDocument, ServiceObject, ServiceValue};
use std::collections::HashSet;

pub fn lookup_builtin_service(name: &str) -> Option<ServiceValue> {
    let key = name.trim();
    if matches!(
        key.to_ascii_lowercase().as_str(),
        "any" | "all" | "application-default"
    ) {
        return None;
    }

    match key.to_ascii_lowercase().as_str() {
        // Common / Fortinet / Check Point / PAN-OS TCP services
        "http" | "junos-http" | "service-http" => tcp("80"),
        "https" | "junos-https" | "service-https" | "ssl" => tcp("443"),
        "http-proxy" | "http_proxy" => tcp("8080"),
        "http-alt" | "https-alt" => tcp("8080,8443"),
        "ssh" | "junos-ssh" => tcp("22"),
        "telnet" | "junos-telnet" => tcp("23"),
        "ftp" | "junos-ftp" => tcp("21"),
        "ftp-data" | "junos-ftp-data" => tcp("20"),
        "smtp" | "junos-smtp" => tcp("25"),
        "smtps" | "junos-smtps" => tcp("465"),
        "submission" => tcp("587"),
        "pop3" | "junos-pop3" => tcp("110"),
        "pop3s" | "junos-pop3s" => tcp("995"),
        "imap" | "imap4" | "junos-imap" => tcp("143"),
        "imaps" | "junos-imaps" => tcp("993"),
        "ldap" | "junos-ldap" => tcp("389"),
        "ldaps" | "junos-ldaps" => tcp("636"),
        "rdp" | "ms-rdp" | "junos-rdp" => tcp("3389"),
        "smb" | "cifs" | "microsoft-ds" | "junos-smb" => tcp("445"),
        "netbios-ssn" | "nbt-session" | "junos-netbios-session" => tcp("139"),
        "mysql" | "junos-mysql" => tcp("3306"),
        "mssql" | "ms-sql" | "junos-ms-sql" => tcp("1433"),
        "postgresql" | "postgres" => tcp("5432"),
        "oracle" | "sqlnet" => tcp("1521"),
        "bgp" | "junos-bgp" => tcp("179"),
        "kerberos" => tcp("88"),
        "pptp" | "junos-pptp" => tcp("1723"),
        "rsync" => tcp("873"),
        "squid" => tcp("3128"),
        "rtsp" | "junos-rtsp" => tcp("554"),
        "h323" | "junos-h323" => tcp("1720"),
        "tacacs" | "junos-tacacs" => tcp("49"),
        "winrm" => tcp("5985-5986"),
        "all_tcp" => tcp("1-65535"),
        "domain-tcp" | "dns-tcp" | "junos-dns-tcp" => tcp("53"),
        "fw1-mgmt" => tcp("18190"),
        "fw1-topo" => tcp("264"),
        "fw1-key" => tcp("256"),
        "cpd" => tcp("18191"),
        "junos-aol" => tcp("5190-5193"),
        "junos-cvspserver" => tcp("2401"),
        "junos-finger" => tcp("79"),
        "junos-gopher" => tcp("70"),
        "junos-http-ext" => tcp("7001"),
        "junos-msn" => tcp("1863"),
        "junos-ms-rpc-tcp" => tcp("135"),
        "junos-nntp" => tcp("119"),
        "junos-printer" => tcp("515"),

        // Common UDP services
        "ntp" | "ntp-udp" | "junos-ntp" => udp("123"),
        "snmp" | "snmp-read" | "junos-snmp" => udp("161"),
        "snmptrap" | "junos-snmptrap" => udp("162"),
        "syslog" | "junos-syslog" => udp("514"),
        "tftp" | "junos-tftp" => udp("69"),
        "dhcp" | "bootp" => udp("67-68"),
        "junos-dhcp-server" => udp("67"),
        "junos-dhcp-client" => udp("68"),
        "ike" | "isakmp" | "junos-ike" => udp("500"),
        "junos-ike-nat" | "ipsec-nat-t" => udp("500,4500"),
        "l2tp" | "junos-l2tp" => udp("1701"),
        "radius" | "junos-radius" => udp("1812-1813"),
        "netbios-ns" | "nbt-ns" => udp("137"),
        "netbios-dgm" | "nbt-datagram" => udp("138"),
        "ldap_udp" => udp("389"),
        "domain-udp" | "dns-udp" | "dns_udp" | "junos-dns-udp" => udp("53"),
        "traceroute" | "junos-traceroute" => udp("33434-33534"),
        "all_udp" => udp("1-65535"),
        "junos-biff" => udp("512"),
        "junos-bootpc" => udp("68"),
        "junos-bootps" | "junos-dhcp-relay" => udp("67"),
        "junos-chargen" => udp("19"),
        "junos-discard" => udp("9"),
        "junos-echo" => udp("7"),
        "junos-gnutella" => udp("6346-6347"),
        "junos-gprs-gtp-c" => udp("2123"),
        "junos-gprs-gtp-u" => udp("2152"),
        "junos-gprs-gtp-v0" => udp("3386"),
        "junos-gtp" => udp("2123,2152,3386"),
        "junos-ms-rpc-udp" => udp("135"),
        "junos-pc-anywhere" => udp("5632"),

        // Combined TCP+UDP
        "dns" | "domain" => Some(ServiceValue::TcpUdp {
            port: "53".into(),
            udp_port: Some("53".into()),
            source_port: None,
        }),
        "sip" | "junos-sip" => Some(ServiceValue::TcpUdp {
            port: "5060".into(),
            udp_port: Some("5060".into()),
            source_port: None,
        }),

        // ICMP & IP protocols
        "ping" | "ping6" | "echo-request" | "junos-ping" | "junos-icmp-ping" => {
            Some(ServiceValue::Icmp {
                icmp_type: Some(8),
                icmp_code: Some(0),
            })
        }
        "all_icmp"
        | "all_icmp6"
        | "icmp"
        | "icmp-proto"
        | "junos-icmp-all"
        | "junos-icmp6-all" => {
            Some(ServiceValue::Icmp {
                icmp_type: None,
                icmp_code: None,
            })
        }
        "gre" | "junos-gre" => Some(ServiceValue::Protocol { protocol: 47 }),
        "esp" | "junos-esp" => Some(ServiceValue::Protocol { protocol: 50 }),
        "ah" | "junos-ah" => Some(ServiceValue::Protocol { protocol: 51 }),
        "ospf" | "junos-ospf" => Some(ServiceValue::Protocol { protocol: 89 }),

        _ => None,
    }
}

fn tcp(port: &str) -> Option<ServiceValue> {
    Some(ServiceValue::Tcp {
        port: port.into(),
        source_port: None,
    })
}

fn udp(port: &str) -> Option<ServiceValue> {
    Some(ServiceValue::Udp {
        port: port.into(),
        source_port: None,
    })
}

/// Materialize any referenced built-in vendor services missing from `doc.services`
/// and `doc.service_groups`.
pub fn materialize_builtin_services(doc: &mut PolicyDocument) {
    let mut defined: HashSet<String> = doc
        .services
        .iter()
        .map(|s| s.name.clone())
        .chain(doc.service_groups.iter().map(|g| g.name.clone()))
        .collect();

    let mut needed: Vec<String> = Vec::new();
    for g in &doc.service_groups {
        needed.extend(g.members.iter().cloned());
    }
    for r in &doc.security_rules {
        needed.extend(r.service.iter().cloned());
    }
    for n in &doc.nat_rules {
        needed.extend(n.service.iter().cloned());
    }

    let mut seen: HashSet<String> = HashSet::new();
    for name in needed {
        if !seen.insert(name.clone()) || defined.contains(&name) {
            continue;
        }
        if let Some(value) = lookup_builtin_service(&name) {
            defined.insert(name.clone());
            doc.services.push(ServiceObject {
                name,
                value,
                description: Some("Vendor built-in service materialized by Interstellar".into()),
            });
        }
    }
}
