use interstellar_ir::net::normalize_cidr;
use interstellar_ir::{AddressValue, NatType, PolicyDocument, ServiceValue};
use std::collections::{HashMap, HashSet};

pub fn emit_panos_xml(doc: &PolicyDocument) -> String {
    let mut out = String::new();
    out.push_str(r#"<?xml version="1.0"?>"#);
    out.push('\n');
    let ver = doc
        .source_version
        .as_deref()
        .filter(|v| v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
        .unwrap_or("10.2.0");
    out.push_str(&format!(
        r#"<config version="{}" urldb="paloaltonetworks">"#,
        esc(ver)
    ));
    out.push('\n');
    out.push_str("  <shared>\n");

    let mut country_map: HashMap<&str, &str> = HashMap::new();
    let mut non_ip_addrs: HashSet<&str> = HashSet::new();
    for a in &doc.addresses {
        match &a.value {
            AddressValue::Country { code } => {
                country_map.insert(a.name.as_str(), code.as_str());
            }
            AddressValue::Mac { .. } | AddressValue::Dynamic { .. } => {
                non_ip_addrs.insert(a.name.as_str());
            }
            _ => {}
        }
    }

    // Addresses
    out.push_str("    <address>\n");
    for a in &doc.addresses {
        match &a.value {
            AddressValue::Country { code } => {
                out.push_str(&format!(
                    "      <!-- country address '{}' mapped inline as ISO region '{}' -->\n",
                    esc_comment(&a.name),
                    esc_comment(code)
                ));
                continue;
            }
            AddressValue::Mac { value } => {
                out.push_str(&format!(
                    "      <!-- skipped MAC address '{}' ({}) — unsupported as PAN-OS L3 address -->\n",
                    esc_comment(&a.name),
                    esc_comment(value)
                ));
                continue;
            }
            AddressValue::Dynamic { sub_type } => {
                out.push_str(&format!(
                    "      <!-- skipped dynamic address '{}' (sub-type: {}) — requires DAG/EDL -->\n",
                    esc_comment(&a.name),
                    esc_comment(sub_type)
                ));
                continue;
            }
            _ => {}
        }
        out.push_str(&format!("      <entry name=\"{}\">\n", esc(&a.name)));
        match &a.value {
            AddressValue::IpNetmask { value } => {
                let cidr = normalize_cidr(value, None);
                out.push_str(&format!("        <ip-netmask>{}</ip-netmask>\n", esc(&cidr)));
            }
            AddressValue::IpRange { from, to } => {
                out.push_str(&format!(
                    "        <ip-range>{}-{}</ip-range>\n",
                    esc(from),
                    esc(to)
                ));
            }
            AddressValue::Fqdn { value } => {
                out.push_str(&format!("        <fqdn>{}</fqdn>\n", esc(value)));
            }
            AddressValue::IpWildcard { ip, mask } => {
                out.push_str(&format!(
                    "        <ip-wildcard>{}</ip-wildcard>\n",
                    esc(&format!("{ip}/{mask}"))
                ));
            }
            AddressValue::Country { .. }
            | AddressValue::Mac { .. }
            | AddressValue::Dynamic { .. } => {}
        }
        if let Some(d) = &a.description {
            out.push_str(&format!("        <description>{}</description>\n", esc(d)));
        }
        out.push_str("      </entry>\n");
    }
    out.push_str("    </address>\n");

    // Address groups (filter out unsupported MAC/Dynamic members, map Country members)
    out.push_str("    <address-group>\n");
    for g in &doc.address_groups {
        let members: Vec<String> = g
            .members
            .iter()
            .filter(|m| !non_ip_addrs.contains(m.as_str()))
            .map(|m| {
                country_map
                    .get(m.as_str())
                    .map(|c| (*c).to_string())
                    .unwrap_or_else(|| m.clone())
            })
            .collect();
        if members.is_empty() {
            continue;
        }
        out.push_str(&format!("      <entry name=\"{}\">\n", esc(&g.name)));
        out.push_str("        <static>\n");
        for m in &members {
            out.push_str(&format!("          <member>{}</member>\n", esc(m)));
        }
        out.push_str("        </static>\n");
        out.push_str("      </entry>\n");
    }
    out.push_str("    </address-group>\n");

    // Services (split TcpUdp into _tcp + _udp + service-group; never emit invalid XML)
    let mut tcpudp_groups: Vec<(String, String, String)> = Vec::new();
    let mut any_svcs: HashSet<&str> = HashSet::new();
    out.push_str("    <service>\n");
    for s in &doc.services {
        match &s.value {
            ServiceValue::Tcp { port, source_port } => {
                write_service_entry(&mut out, &s.name, "tcp", port, source_port.as_deref(), s.description.as_deref());
            }
            ServiceValue::Udp { port, source_port } => {
                write_service_entry(&mut out, &s.name, "udp", port, source_port.as_deref(), s.description.as_deref());
            }
            ServiceValue::TcpUdp {
                port,
                udp_port,
                source_port,
            } => {
                let tcp_name = format!("{}_tcp", truncate_for_suffix(&s.name, 4));
                let udp_name = format!("{}_udp", truncate_for_suffix(&s.name, 4));
                let u_port = udp_port.as_deref().unwrap_or(port.as_str());
                write_service_entry(&mut out, &tcp_name, "tcp", port, source_port.as_deref(), s.description.as_deref());
                write_service_entry(&mut out, &udp_name, "udp", u_port, source_port.as_deref(), s.description.as_deref());
                tcpudp_groups.push((s.name.clone(), tcp_name, udp_name));
            }
            ServiceValue::Icmp { icmp_type, icmp_code } => {
                out.push_str(&format!(
                    "      <!-- service '{}' is ICMP (type={:?}, code={:?}) — map to PAN-OS App-ID 'ping'/'icmp' -->\n",
                    esc_comment(&s.name),
                    icmp_type,
                    icmp_code
                ));
                any_svcs.insert(s.name.as_str());
            }
            ServiceValue::Protocol { protocol } => {
                out.push_str(&format!(
                    "      <!-- service '{}' is IP protocol {} — map to PAN-OS App-ID or service -->\n",
                    esc_comment(&s.name),
                    protocol
                ));
                any_svcs.insert(s.name.as_str());
            }
            ServiceValue::Any => {
                any_svcs.insert(s.name.as_str());
            }
        }
    }
    out.push_str("    </service>\n");

    out.push_str("    <service-group>\n");
    for (grp, tcp_m, udp_m) in &tcpudp_groups {
        out.push_str(&format!("      <entry name=\"{}\">\n", esc(grp)));
        out.push_str("        <members>\n");
        out.push_str(&format!("          <member>{}</member>\n", esc(tcp_m)));
        out.push_str(&format!("          <member>{}</member>\n", esc(udp_m)));
        out.push_str("        </members>\n");
        out.push_str("      </entry>\n");
    }
    for g in &doc.service_groups {
        let members: Vec<&String> = g
            .members
            .iter()
            .filter(|m| !any_svcs.contains(m.as_str()))
            .collect();
        if members.is_empty() {
            continue;
        }
        out.push_str(&format!("      <entry name=\"{}\">\n", esc(&g.name)));
        out.push_str("        <members>\n");
        for m in members {
            out.push_str(&format!("          <member>{}</member>\n", esc(m)));
        }
        out.push_str("        </members>\n");
        out.push_str("      </entry>\n");
    }
    out.push_str("    </service-group>\n");

    if !doc.profile_groups.is_empty() {
        out.push_str("    <profile-group>\n");
        for p in &doc.profile_groups {
            out.push_str(&format!("      <entry name=\"{}\">\n", esc(&p.name)));
            if let Some(v) = &p.virus {
                out.push_str(&format!("        <virus><member>{}</member></virus>\n", esc(v)));
            }
            if let Some(v) = &p.spyware {
                out.push_str(&format!(
                    "        <spyware><member>{}</member></spyware>\n",
                    esc(v)
                ));
            }
            if let Some(v) = &p.vulnerability {
                out.push_str(&format!(
                    "        <vulnerability><member>{}</member></vulnerability>\n",
                    esc(v)
                ));
            }
            if let Some(v) = &p.url_filtering {
                out.push_str(&format!(
                    "        <url-filtering><member>{}</member></url-filtering>\n",
                    esc(v)
                ));
            }
            if let Some(v) = &p.file_blocking {
                out.push_str(&format!(
                    "        <file-blocking><member>{}</member></file-blocking>\n",
                    esc(v)
                ));
            }
            if let Some(v) = &p.wildfire {
                out.push_str(&format!(
                    "        <wildfire-analysis><member>{}</member></wildfire-analysis>\n",
                    esc(v)
                ));
            }
            out.push_str("      </entry>\n");
        }
        out.push_str("    </profile-group>\n");
    }

    out.push_str("  </shared>\n");

    // Device vsys rulebase
    out.push_str("  <devices>\n");
    out.push_str("    <entry name=\"localhost.localdomain\">\n");
    out.push_str("      <vsys>\n");
    out.push_str("        <entry name=\"vsys1\">\n");

    if !doc.zones.is_empty() {
        out.push_str("          <zone>\n");
        for z in &doc.zones {
            out.push_str(&format!("            <entry name=\"{}\">\n", esc(&z.name)));
            if !z.interfaces.is_empty() {
                out.push_str("              <network>\n");
                write_members(&mut out, "layer3", &z.interfaces, 16);
                out.push_str("              </network>\n");
            }
            out.push_str("            </entry>\n");
        }
        out.push_str("          </zone>\n");
    }

    out.push_str("          <rulebase>\n");
    out.push_str("            <security>\n");
    out.push_str("              <rules>\n");
    for r in &doc.security_rules {
        out.push_str(&format!("                <entry name=\"{}\">\n", esc(&r.name)));
        write_members(&mut out, "from", &r.from_zones, 18);
        write_members(&mut out, "to", &r.to_zones, 18);
        let src = map_rule_addrs(&r.source, &country_map, &non_ip_addrs);
        let dst = map_rule_addrs(&r.destination, &country_map, &non_ip_addrs);
        let svc = map_rule_svcs(&r.service, &any_svcs);
        write_members(&mut out, "source", &src, 18);
        write_members(&mut out, "destination", &dst, 18);
        if !r.source_users.is_empty() {
            write_members(&mut out, "source-user", &r.source_users, 18);
        }
        write_members(&mut out, "application", &r.application, 18);
        write_members(&mut out, "service", &svc, 18);
        if r.source_negate {
            out.push_str("                  <negate-source>yes</negate-source>\n");
        }
        if r.destination_negate {
            out.push_str("                  <negate-destination>yes</negate-destination>\n");
        }
        out.push_str(&format!(
            "                  <action>{}</action>\n",
            r.action.as_panos()
        ));
        if r.log_end {
            out.push_str("                  <log-end>yes</log-end>\n");
        }
        if r.log_start {
            out.push_str("                  <log-start>yes</log-start>\n");
        }
        if r.disabled {
            out.push_str("                  <disabled>yes</disabled>\n");
        }
        if let Some(sched) = &r.schedule {
            out.push_str(&format!(
                "                  <schedule>{}</schedule>\n",
                esc(sched)
            ));
        }
        if let Some(d) = &r.description {
            out.push_str(&format!(
                "                  <description>{}</description>\n",
                esc(d)
            ));
        }
        if let Some(pg) = &r.profile_group {
            out.push_str("                  <profile-setting>\n");
            out.push_str(&format!("                    <group><member>{}</member></group>\n", esc(pg)));
            out.push_str("                  </profile-setting>\n");
        } else if !r.profiles.is_empty() {
            out.push_str("                  <profile-setting>\n");
            out.push_str("                    <profiles>\n");
            for (k, v) in &r.profiles {
                let tag = PolicyDocument::sanitize_name(k);
                out.push_str(&format!(
                    "                      <{tag}><member>{}</member></{tag}>\n",
                    esc(v)
                ));
            }
            out.push_str("                    </profiles>\n");
            out.push_str("                  </profile-setting>\n");
        }
        out.push_str("                </entry>\n");
    }
    out.push_str("              </rules>\n");
    out.push_str("            </security>\n");

    if !doc.nat_rules.is_empty() {
        out.push_str("            <nat>\n");
        out.push_str("              <rules>\n");
        for n in &doc.nat_rules {
            out.push_str(&format!("                <entry name=\"{}\">\n", esc(&n.name)));
            write_members(&mut out, "from", &n.from_zones, 18);
            write_members(&mut out, "to", &n.to_zones, 18);
            write_members(&mut out, "source", &n.source, 18);
            write_members(&mut out, "destination", &n.destination, 18);
            if n.service.len() == 1 && n.service[0] != "any" && !any_svcs.contains(n.service[0].as_str()) {
                out.push_str(&format!(
                    "                  <service>{}</service>\n",
                    esc(&n.service[0])
                ));
            } else {
                out.push_str("                  <service>any</service>\n");
            }

            if n.translated_source.is_some() || n.source_translation_interface.is_some() {
                out.push_str("                  <source-translation>\n");
                if n.nat_type == NatType::Static {
                    if let Some(ts) = &n.translated_source {
                        out.push_str("                    <static-ip>\n");
                        out.push_str(&format!(
                            "                      <translated-address>{}</translated-address>\n",
                            esc(ts)
                        ));
                        out.push_str("                    </static-ip>\n");
                    }
                } else {
                    out.push_str("                    <dynamic-ip-and-port>\n");
                    if let Some(ts) = &n.translated_source {
                        out.push_str("                      <translated-address>\n");
                        out.push_str(&format!(
                            "                        <member>{}</member>\n",
                            esc(ts)
                        ));
                        out.push_str("                      </translated-address>\n");
                    } else if let Some(iface) = &n.source_translation_interface {
                        out.push_str("                      <interface-address>\n");
                        out.push_str(&format!(
                            "                        <interface>{}</interface>\n",
                            esc(iface)
                        ));
                        out.push_str("                      </interface-address>\n");
                    }
                    out.push_str("                    </dynamic-ip-and-port>\n");
                }
                out.push_str("                  </source-translation>\n");
            }

            if let Some(td) = &n.translated_destination {
                out.push_str("                  <destination-translation>\n");
                out.push_str(&format!(
                    "                    <translated-address>{}</translated-address>\n",
                    esc(td)
                ));
                if let Some(tp) = &n.translated_port {
                    out.push_str(&format!(
                        "                    <translated-port>{}</translated-port>\n",
                        esc(tp)
                    ));
                }
                out.push_str("                  </destination-translation>\n");
            }

            if n.disabled {
                out.push_str("                  <disabled>yes</disabled>\n");
            }
            if let Some(d) = &n.description {
                out.push_str(&format!(
                    "                  <description>{}</description>\n",
                    esc(d)
                ));
            }
            out.push_str("                </entry>\n");
        }
        out.push_str("              </rules>\n");
        out.push_str("            </nat>\n");
    }

    out.push_str("          </rulebase>\n");
    out.push_str("        </entry>\n");
    out.push_str("      </vsys>\n");

    if !doc.ike_gateways.is_empty()
        || !doc.ipsec_tunnels.is_empty()
        || !doc.static_routes.is_empty()
    {
        out.push_str("      <network>\n");
        if !doc.ike_gateways.is_empty() {
            out.push_str("        <ike>\n");
            out.push_str("          <gateway>\n");
            for g in &doc.ike_gateways {
                out.push_str(&format!("            <entry name=\"{}\">\n", esc(&g.name)));
                out.push_str("              <peer-address>\n");
                out.push_str(&format!("                <ip>{}</ip>\n", esc(&g.peer_ip)));
                out.push_str("              </peer-address>\n");
                out.push_str("              <protocol>\n");
                out.push_str(&format!(
                    "                <version>{}</version>\n",
                    esc(&g.ike_version)
                ));
                out.push_str("              </protocol>\n");
                out.push_str("            </entry>\n");
            }
            out.push_str("          </gateway>\n");
            out.push_str("        </ike>\n");
        }
        if !doc.ipsec_tunnels.is_empty() {
            out.push_str("        <tunnel>\n");
            out.push_str("          <ipsec>\n");
            for t in &doc.ipsec_tunnels {
                out.push_str(&format!("            <entry name=\"{}\">\n", esc(&t.name)));
                out.push_str("              <auto-key>\n");
                out.push_str("                <ike-gateway>\n");
                out.push_str(&format!(
                    "                  <entry name=\"{}\"/>\n",
                    esc(&t.ike_gateway)
                ));
                out.push_str("                </ike-gateway>\n");
                out.push_str("              </auto-key>\n");
                out.push_str("            </entry>\n");
            }
            out.push_str("          </ipsec>\n");
            out.push_str("        </tunnel>\n");
        }
        if !doc.static_routes.is_empty() {
            out.push_str("        <virtual-router>\n");
            out.push_str("          <entry name=\"default\">\n");
            out.push_str("            <routing-table>\n");
            out.push_str("              <ip>\n");
            out.push_str("                <static-route>\n");
            for (idx, rt) in doc.static_routes.iter().enumerate() {
                let rname = rt
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("route_{}", idx + 1));
                out.push_str(&format!(
                    "                  <entry name=\"{}\">\n",
                    esc(&rname)
                ));
                out.push_str(&format!(
                    "                    <destination>{}</destination>\n",
                    esc(&normalize_cidr(&rt.destination, None))
                ));
                if let Some(gw) = &rt.gateway {
                    out.push_str(&format!(
                        "                    <nexthop><ip-address>{}</ip-address></nexthop>\n",
                        esc(gw)
                    ));
                }
                if let Some(iface) = &rt.interface {
                    out.push_str(&format!(
                        "                    <interface>{}</interface>\n",
                        esc(iface)
                    ));
                }
                if let Some(dist) = rt.distance {
                    out.push_str(&format!(
                        "                    <metric>{dist}</metric>\n"
                    ));
                }
                out.push_str("                  </entry>\n");
            }
            out.push_str("                </static-route>\n");
            out.push_str("              </ip>\n");
            out.push_str("            </routing-table>\n");
            out.push_str("          </entry>\n");
            out.push_str("        </virtual-router>\n");
        }
        out.push_str("      </network>\n");
    }

    out.push_str("    </entry>\n");
    out.push_str("  </devices>\n");
    out.push_str("</config>\n");
    out
}

fn write_service_entry(
    out: &mut String,
    name: &str,
    proto: &str,
    port: &str,
    source_port: Option<&str>,
    description: Option<&str>,
) {
    out.push_str(&format!("      <entry name=\"{}\">\n", esc(name)));
    out.push_str("        <protocol>\n");
    out.push_str(&format!("          <{proto}>\n"));
    out.push_str(&format!("            <port>{}</port>\n", esc(port)));
    if let Some(sp) = source_port {
        out.push_str(&format!(
            "            <source-port>{}</source-port>\n",
            esc(sp)
        ));
    }
    out.push_str(&format!("          </{proto}>\n"));
    out.push_str("        </protocol>\n");
    if let Some(d) = description {
        out.push_str(&format!("        <description>{}</description>\n", esc(d)));
    }
    out.push_str("      </entry>\n");
}

fn map_rule_addrs(
    list: &[String],
    country_map: &HashMap<&str, &str>,
    non_ip_addrs: &HashSet<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = list
        .iter()
        .filter(|m| !non_ip_addrs.contains(m.as_str()))
        .map(|m| {
            country_map
                .get(m.as_str())
                .map(|c| (*c).to_string())
                .unwrap_or_else(|| m.clone())
        })
        .collect();
    if out.is_empty() {
        out.push("any".into());
    }
    out
}

fn map_rule_svcs(list: &[String], any_svcs: &HashSet<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in list {
        let mapped = if any_svcs.contains(s.as_str()) {
            "any".to_string()
        } else {
            s.clone()
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    if out.is_empty() {
        out.push("any".into());
    }
    out
}

fn truncate_for_suffix(s: &str, suffix_len: usize) -> &str {
    let max = 63usize.saturating_sub(suffix_len);
    if s.len() > max {
        &s[..max]
    } else {
        s
    }
}

fn write_members(out: &mut String, tag: &str, members: &[String], indent: usize) {
    let pad = " ".repeat(indent);
    out.push_str(&format!("{pad}<{tag}>\n"));
    for m in members {
        out.push_str(&format!("{pad}  <member>{}</member>\n", esc(m)));
    }
    out.push_str(&format!("{pad}</{tag}>\n"));
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn esc_comment(s: &str) -> String {
    s.replace("--", "- -")
}
