# Real-World Vendor Configuration & Backup Corpus

This directory contains **54 public open-source firewall configurations and full backup exports** (~1.39 MB total) collected to benchmark and optimize Interstellar's parsers, IR, validation, and PAN-OS emitters against real production syntax.

All existing minimal unit fixtures under `fixtures/{vendor}/sample.*` remain untouched.

## Summary by Vendor

| Vendor | Directory | Files | Total Size | Representative Full Backups / Exports |
|---|---|---:|---:|---|
| **Fortinet (FortiOS)** | `fixtures/realworld/fortinet/` | 9 | 341,389 B | `fortigate_full_backup.conf` (`show full-configuration`) |
| **Cisco ASA** | `fixtures/realworld/cisco/` | 11 | 13,696 B | `asa_9.1_running_config.cfg` (`show running-config`) |
| **Check Point (R80+/Gaia)** | `fixtures/realworld/checkpoint/` | 17 | 749,822 B | `show-access-rulebase.json`, `show-nat-rulebase.json`, `show-services-*.json`, `gaia_*.clish` |
| **Juniper SRX (Junos)** | `fixtures/realworld/junos/` | 10 | 22,529 B | `srx_junos_12.1_full.conf` (`show configuration` brace format) |
| **Palo Alto (PAN-OS / Panorama)** | `fixtures/realworld/panos/` | 7 | 267,245 B | `iron_skillet_panos_v11_full.xml`, `iron_skillet_panorama_v11_full.xml`, `panorama_10.0_merger.xml` |

## Upstream Sources & Licenses

- **Batfish (`batfish/batfish`)** — Apache-2.0 License: grammar `testconfigs` and Check Point Management API snapshot exports (`cp_mgmt/Parent/`).
- **Azure VPN Config Samples (`Azure/Azure-vpn-config-samples`)** — MIT License: full device configuration backups for FortiGate (`show full-configuration`), Cisco ASA 9.2 (`show running-config`), and Juniper SRX (`show configuration`).
- **Palo Alto Networks IronSkillet (`PaloAltoNetworks/iron-skillet`, `panos_v11.0`)** — Apache-2.0 / MIT (PANW open-source templates): full loadable PAN-OS v11.0 and Panorama v11.0 XML configurations.
- **Palo Alto Networks `pan-os-php` (`PaloAltoNetworks/pan-os-php`)** — ISC / PANW open-source: Panorama 10.0 multi-device-group XML merger fixture (`panorama-10.0-merger.xml`).

## Optimization Targets Unlocked by These Files

| Vendor | Real-World Constructs Present | Current Interstellar Gap / Optimization Target |
|---|---|---|
| **Fortinet** | `fortigate_full_backup.conf` includes `config system interface`, `config firewall address` (wildcard/fqdn/subnet), `config firewall service custom` (built-in & custom), `config firewall policy` with `nat enable`, `config vpn ipsec phase1-interface`/`phase2-interface`; `batfish_*.conf` covers zones, addrgrps, VDOM/policy moves, static routes. | Convert dotted netmasks (`255.255.255.0`) to CIDR (`/24`); handle `set nat enable` & `poolname` on policies instead of blanket `ippool` SNAT; handle `config system zone` / interfaces; map built-in FortiOS service names (`HTTPS`, `ALL`, `PING`). |
| **Cisco ASA** | `asa_9.1_running_config.cfg` and `batfish_asa_*.cfg` contain nested `object-group network`/`service`, `object network` auto-NAT (`nat (inside,outside) after-auto source dynamic any interface`), twice-NAT (`nat ... source static ... destination static ...`), `access-group`, and inline `service-object` / named ports (`eq www`). | Convert dotted netmasks to CIDR; support object-level auto-NAT and dual-sided twice-NAT (`NatType` needs source + destination translation); bind ACLs to zones via `access-group`; resolve nested object-groups and named/operator ports (`eq`, `gt`, `lt`, `range`). |
| **Check Point** | `show-access-rulebase.json` and `show-nat-rulebase.json` are paginated arrays (`[ { rulebase, objects-dictionary, from, to, total }, ... ]`) with `objects-dictionary`, `access-section`, `method` (`static`/`hide`), `original-*`/`translated-*` single objects (`CpmiAnyObject` / `Global` `"Original"`), plus Gaia clish files (`gaia_*.clish`). | Support `objects-dictionary` ingestion without duplicate traversal; parse `method` (`static` vs `hide`) and `"Original"` sentinels properly instead of hardcoding `NatType::Source`; handle paginated API arrays, `access-section` nesting, negation flags, and `show-services-{tcp,udp,icmp}.json`. |
| **Juniper SRX** | `srx_junos_12.1_full.conf` uses `show configuration` hierarchical braces with `;` line terminators, `## SECRET-DATA` comments, `security zones security-zone ... interfaces`, `address-book`, `policies`, and `ike`/`ipsec`; `batfish_*.conf` covers multi-line `set applications`, `application-set`, zone-attached address books, `nat-source`, `nat-dest`, and `juniper-nat-static`. | Strip trailing `;` and `##` comments in `flatten_hierarchy`; support multi-line `applications application` updates instead of skipping existing names; parse zone-scoped `address-book` and `application-set`; add destination NAT and static NAT parsers. |
| **PAN-OS / Panorama** | `iron_skillet_panos_v11_full.xml`, `iron_skillet_panorama_v11_full.xml`, and `panorama_10.0_merger.xml` contain `<shared>`, `<device-group>`, `<pre-rulebase>`, `<post-rulebase>`, `<vsys>`, `<profiles>`, `<profile-group>`, and `nat` rules; `batfish_*.set` provides PAN-OS `set`-format Panorama configs. | Support `<device-group>`, `<pre-rulebase>`, and `<post-rulebase>` in `panos.rs`; replace single `entry_name` variable with an `<entry>` stack; populate `rule_profile_group`; add PAN-OS `set`-format input parsing and valid XML/CIDR emission. |
