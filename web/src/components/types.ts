export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? "";

export type AddressValue =
  | { kind: "ip_netmask"; value: string }
  | { kind: "ip_range"; from: string; to: string }
  | { kind: "fqdn"; value: string }
  | { kind: "ip_wildcard"; ip: string; mask: string }
  | { kind: "country"; code: string }
  | { kind: "mac"; value: string }
  | { kind: "dynamic"; sub_type: string };

export interface AddressObject {
  name: string;
  value: AddressValue;
  description?: string;
  tags?: string[];
  associated_interface?: string;
}

export type ServiceValue =
  | { kind: "tcp"; port: string; source_port?: string }
  | { kind: "udp"; port: string; source_port?: string }
  | { kind: "tcp_udp"; port: string; udp_port?: string; source_port?: string }
  | { kind: "icmp"; icmp_type?: number; icmp_code?: number }
  | { kind: "protocol"; protocol: number }
  | { kind: "any" };

export interface ServiceObject {
  name: string;
  value: ServiceValue;
  description?: string;
}

export type RuleAction =
  | "allow"
  | "deny"
  | "drop"
  | "reset_client"
  | "reset_server"
  | "reset_both";

export interface SecurityRule {
  name: string;
  from_zones: string[];
  to_zones: string[];
  source: string[];
  destination: string[];
  application: string[];
  service: string[];
  action: RuleAction;
  disabled: boolean;
  log_start: boolean;
  log_end: boolean;
  description?: string;
  tags?: string[];
  profile_group?: string;
  profiles?: Record<string, string>;
  source_negate?: boolean;
  destination_negate?: boolean;
  service_negate?: boolean;
  source_users?: string[];
  schedule?: string;
  internet_services?: string[];
  nat_enabled?: boolean;
}

export interface NatRule {
  name: string;
  nat_type: "source" | "destination" | "static" | "both";
  from_zones: string[];
  to_zones: string[];
  source: string[];
  destination: string[];
  service: string[];
  translated_source?: string;
  translated_destination?: string;
  translated_service?: string;
  source_translation_interface?: string;
  original_port?: string;
  translated_port?: string;
  protocol?: string;
  disabled?: boolean;
  description?: string;
}

export interface NetworkInterface {
  name: string;
  ip?: string;
  vlan_id?: number;
  parent?: string;
  zone?: string;
  role?: string;
  description?: string;
}

export interface SecurityZone {
  name: string;
  interfaces: string[];
  description?: string;
}

export interface StaticRoute {
  name?: string;
  destination: string;
  gateway?: string;
  interface?: string;
  distance?: number;
  description?: string;
}

export interface IkeGateway {
  name: string;
  peer_ip: string;
  ike_version: string;
}

export interface IpsecTunnel {
  name: string;
  ike_gateway: string;
  proxy_ids?: string[];
}

export interface DocumentSummary {
  vendor: string;
  addresses: number;
  address_groups: number;
  services: number;
  service_groups: number;
  security_rules: number;
  nat_rules: number;
  ike_gateways: number;
  ipsec_tunnels: number;
  profile_groups: number;
  interfaces?: number;
  zones?: number;
  static_routes?: number;
  schedules?: number;
  warnings: number;
}

export interface PolicyDocument {
  vendor: string;
  source_name?: string;
  source_version?: string;
  addresses: AddressObject[];
  address_groups: { name: string; members: string[]; description?: string }[];
  services: ServiceObject[];
  service_groups: { name: string; members: string[]; description?: string }[];
  security_rules: SecurityRule[];
  nat_rules: NatRule[];
  ike_gateways: IkeGateway[];
  ipsec_tunnels: IpsecTunnel[];
  interfaces?: NetworkInterface[];
  zones?: SecurityZone[];
  static_routes?: StaticRoute[];
  warnings: string[];
}

export interface ValidationIssue {
  severity: "error" | "warning" | "info";
  code: string;
  message: string;
  object?: string;
}

export interface ValidationReport {
  issues: ValidationIssue[];
}

export interface AnalysisReport {
  unused_addresses: string[];
  unused_services: string[];
  unused_address_groups: string[];
  unused_service_groups: string[];
  shadowed_rules: { earlier: string; later: string; reason: string }[];
  broad_allows: string[];
  duplicate_rules: [string, string][];
}

export interface SourceConfig {
  id: string;
  filename: string;
  vendor: string;
  imported_at: string;
  summary?: DocumentSummary;
}

export interface ProjectListItem {
  id: string;
  name: string;
  created_at: string;
  updated_at: string;
  vendor: string;
  rules: number;
  addresses: number;
  sources: number;
}

export interface WorkspaceProjectView {
  id: string;
  name: string;
  created_at: string;
  updated_at: string;
  notes?: string;
  sources: SourceConfig[];
  summary: DocumentSummary;
  document: PolicyDocument;
  validation: ValidationReport;
  analysis: AnalysisReport;
  report_markdown: string;
}

export function formatAddressValue(a: AddressObject): string {
  const v = a.value;
  if (v.kind === "ip_netmask") return v.value;
  if (v.kind === "ip_range") return `${v.from}-${v.to}`;
  if (v.kind === "fqdn") return v.value;
  if (v.kind === "ip_wildcard") return `${v.ip}/${v.mask}`;
  if (v.kind === "country") return v.code;
  if (v.kind === "mac") return v.value;
  if (v.kind === "dynamic") return v.sub_type;
  return "";
}

export function formatServiceValue(s: ServiceObject): string {
  const v = s.value;
  if (v.kind === "tcp" || v.kind === "udp") return v.port;
  if (v.kind === "tcp_udp") {
    return v.udp_port ? `tcp:${v.port} / udp:${v.udp_port}` : v.port;
  }
  if (v.kind === "protocol") return `proto ${v.protocol}`;
  if (v.kind === "icmp") return v.icmp_type != null ? `type ${v.icmp_type}` : "icmp";
  return "any";
}
