"use client";

import { useMemo, useState } from "react";
import {
  AddressObject,
  NatRule,
  PolicyDocument,
  SecurityRule,
  ServiceObject,
  formatAddressValue,
  formatServiceValue,
} from "./types";

const PAGE_SIZE = 100;

function Pager({
  total,
  page,
  onChange,
}: {
  total: number;
  page: number;
  onChange: (next: number) => void;
}) {
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  return (
    <div className="flex items-center gap-2 text-xs text-zinc-500">
      <span className="tabular-nums">
        {total.toLocaleString()} items · {page + 1}/{totalPages}
      </span>
      <button
        type="button"
        disabled={page <= 0}
        onClick={() => onChange(page - 1)}
        className="rounded border border-zinc-200 bg-white px-2 py-1 text-xs text-zinc-700 hover:bg-zinc-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
      >
        Prev
      </button>
      <button
        type="button"
        disabled={page + 1 >= totalPages}
        onClick={() => onChange(page + 1)}
        className="rounded border border-zinc-200 bg-white px-2 py-1 text-xs text-zinc-700 hover:bg-zinc-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
      >
        Next
      </button>
    </div>
  );
}

function Chips({ items, max = 3 }: { items: string[]; max?: number }) {
  const list = items.length ? items : ["any"];
  return (
    <div className="flex flex-wrap gap-1 max-w-xs">
      {list.slice(0, max).map((x, idx) => (
        <span
          key={`${x}-${idx}`}
          title={x}
          className="inline-block max-w-[180px] truncate rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-[11px] text-zinc-800"
        >
          {x}
        </span>
      ))}
      {list.length > max && (
        <span className="text-[11px] text-zinc-500">+{list.length - max}</span>
      )}
    </div>
  );
}

export function AddressesTable({
  addresses,
  onAdd,
  onEdit,
  onDelete,
}: {
  addresses: AddressObject[];
  onAdd: () => void;
  onEdit: (idx: number) => void;
  onDelete: (idx: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return addresses
      .map((item, idx) => ({ item, idx }))
      .filter(
        ({ item }) =>
          !q ||
          item.name.toLowerCase().includes(q) ||
          formatAddressValue(item).toLowerCase().includes(q)
      );
  }, [addresses, query]);

  const safePage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const rows = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(0);
          }}
          placeholder="Search addresses by name or value…"
          className="w-full sm:w-80 rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
        />
        <div className="flex items-center gap-3">
          <Pager total={filtered.length} page={safePage} onChange={setPage} />
          <button
            type="button"
            onClick={onAdd}
            className="rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 cursor-pointer"
          >
            Add address
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">Value</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-zinc-400">
                    No matching addresses
                  </td>
                </tr>
              ) : (
                rows.map(({ item, idx }) => (
                  <tr key={`${item.name}-${idx}`} className="hover:bg-zinc-50">
                    <td className="px-4 py-2 font-mono text-zinc-900">{item.name}</td>
                    <td className="px-4 py-2 text-zinc-500">{item.value.kind}</td>
                    <td className="px-4 py-2 font-mono text-zinc-700">
                      {formatAddressValue(item)}
                    </td>
                    <td className="px-4 py-2 text-right whitespace-nowrap space-x-3">
                      <button
                        type="button"
                        onClick={() => onEdit(idx)}
                        className="text-zinc-700 hover:text-zinc-950 font-medium cursor-pointer"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => onDelete(idx)}
                        className="text-zinc-400 hover:text-red-700 cursor-pointer"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function ServicesTable({
  services,
  onAdd,
  onEdit,
  onDelete,
}: {
  services: ServiceObject[];
  onAdd: () => void;
  onEdit: (idx: number) => void;
  onDelete: (idx: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return services
      .map((item, idx) => ({ item, idx }))
      .filter(
        ({ item }) =>
          !q ||
          item.name.toLowerCase().includes(q) ||
          formatServiceValue(item).toLowerCase().includes(q)
      );
  }, [services, query]);

  const safePage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const rows = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(0);
          }}
          placeholder="Search services by name or port…"
          className="w-full sm:w-80 rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
        />
        <div className="flex items-center gap-3">
          <Pager total={filtered.length} page={safePage} onChange={setPage} />
          <button
            type="button"
            onClick={onAdd}
            className="rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 cursor-pointer"
          >
            Add service
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Protocol</th>
                <th className="px-4 py-2.5 font-medium">Ports</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-zinc-400">
                    No matching services
                  </td>
                </tr>
              ) : (
                rows.map(({ item, idx }) => (
                  <tr key={`${item.name}-${idx}`} className="hover:bg-zinc-50">
                    <td className="px-4 py-2 font-mono text-zinc-900">{item.name}</td>
                    <td className="px-4 py-2 text-zinc-500">{item.value.kind}</td>
                    <td className="px-4 py-2 font-mono text-zinc-700">
                      {formatServiceValue(item)}
                    </td>
                    <td className="px-4 py-2 text-right whitespace-nowrap space-x-3">
                      <button
                        type="button"
                        onClick={() => onEdit(idx)}
                        className="text-zinc-700 hover:text-zinc-950 font-medium cursor-pointer"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => onDelete(idx)}
                        className="text-zinc-400 hover:text-red-700 cursor-pointer"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function RulesTable({
  rules,
  onAdd,
  onEdit,
  onDelete,
}: {
  rules: SecurityRule[];
  onAdd: () => void;
  onEdit: (idx: number) => void;
  onDelete: (idx: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => {
        if (!q) return true;
        return [
          item.name,
          item.from_zones.join(" "),
          item.to_zones.join(" "),
          item.source.join(" "),
          item.destination.join(" "),
          item.service.join(" "),
        ].some((s) => s.toLowerCase().includes(q));
      });
  }, [rules, query]);

  const safePage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const rows = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(0);
          }}
          placeholder="Search rules by name, zone, source, destination, or service…"
          className="w-full sm:w-96 rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
        />
        <div className="flex items-center gap-3">
          <Pager total={filtered.length} page={safePage} onChange={setPage} />
          <button
            type="button"
            onClick={onAdd}
            className="rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 cursor-pointer"
          >
            Add rule
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Zones</th>
                <th className="px-4 py-2.5 font-medium">Source</th>
                <th className="px-4 py-2.5 font-medium">Destination</th>
                <th className="px-4 py-2.5 font-medium">Service</th>
                <th className="px-4 py-2.5 font-medium">Action</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-zinc-400">
                    No matching security rules
                  </td>
                </tr>
              ) : (
                rows.map(({ item, idx }) => (
                  <tr
                    key={`${item.name}-${idx}`}
                    className={`hover:bg-zinc-50 ${item.disabled ? "opacity-55" : ""}`}
                  >
                    <td className="px-4 py-2 font-mono text-zinc-900">
                      {item.name}
                      {item.disabled && (
                        <span className="ml-2 text-[10px] font-sans uppercase text-zinc-400">
                          disabled
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2 font-mono text-zinc-600 whitespace-nowrap">
                      {item.from_zones.join(", ")} → {item.to_zones.join(", ")}
                    </td>
                    <td className="px-4 py-2">
                      <Chips items={item.source} />
                    </td>
                    <td className="px-4 py-2">
                      <Chips items={item.destination} />
                    </td>
                    <td className="px-4 py-2">
                      <Chips items={item.service} max={2} />
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap font-medium">
                      <span
                        className={
                          item.action === "allow"
                            ? "text-emerald-700"
                            : item.action === "deny" || item.action === "drop"
                              ? "text-red-700"
                              : "text-amber-700"
                        }
                      >
                        {item.action}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-right whitespace-nowrap space-x-3">
                      <button
                        type="button"
                        onClick={() => onEdit(idx)}
                        className="text-zinc-700 hover:text-zinc-950 font-medium cursor-pointer"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => onDelete(idx)}
                        className="text-zinc-400 hover:text-red-700 cursor-pointer"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function NatTable({ natRules }: { natRules: NatRule[] }) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return natRules.filter(
      (n) =>
        !q ||
        n.name.toLowerCase().includes(q) ||
        n.destination.join(" ").toLowerCase().includes(q) ||
        n.source.join(" ").toLowerCase().includes(q)
    );
  }, [natRules, query]);

  const safePage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
  const rows = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(0);
          }}
          placeholder="Search NAT rules…"
          className="w-full sm:w-80 rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
        />
        <Pager total={filtered.length} page={safePage} onChange={setPage} />
      </div>

      <div className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">Zones</th>
                <th className="px-4 py-2.5 font-medium">Original</th>
                <th className="px-4 py-2.5 font-medium">Translation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-zinc-400">
                    No NAT rules
                  </td>
                </tr>
              ) : (
                rows.map((n, idx) => {
                  const trans = [
                    n.translated_source ? `src→${n.translated_source}` : null,
                    n.source_translation_interface
                      ? `if→${n.source_translation_interface}`
                      : null,
                    n.translated_destination
                      ? `dst→${n.translated_destination}${n.translated_port ? ":" + n.translated_port : ""}`
                      : null,
                  ].filter(Boolean);
                  return (
                    <tr key={`${n.name}-${idx}`} className="hover:bg-zinc-50">
                      <td className="px-4 py-2 font-mono text-zinc-900">{n.name}</td>
                      <td className="px-4 py-2 text-zinc-600">{n.nat_type}</td>
                      <td className="px-4 py-2 font-mono text-zinc-600">
                        {n.from_zones.join(", ")} → {n.to_zones.join(", ")}
                      </td>
                      <td className="px-4 py-2">
                        <Chips items={[...n.source, ...n.destination]} />
                      </td>
                      <td className="px-4 py-2 font-mono text-zinc-700">
                        {trans.join(" · ") || "—"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function NetworkView({ doc }: { doc: PolicyDocument }) {
  const interfaces = doc.interfaces ?? [];
  const zones = doc.zones ?? [];
  const routes = doc.static_routes ?? [];
  const vpnRows = [
    ...(doc.ike_gateways ?? []).map((g) => ({
      kind: "IKE",
      name: g.name,
      peer: g.peer_ip,
      detail: g.ike_version,
    })),
    ...(doc.ipsec_tunnels ?? []).map((t) => ({
      kind: "IPsec",
      name: t.name,
      peer: t.ike_gateway,
      detail: `${t.proxy_ids?.length ?? 0} proxy IDs`,
    })),
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <SimpleSection title="Interfaces" empty={interfaces.length === 0}>
        <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
          <tr>
            <th className="px-4 py-2 font-medium">Name</th>
            <th className="px-4 py-2 font-medium">IP / CIDR</th>
            <th className="px-4 py-2 font-medium">VLAN</th>
            <th className="px-4 py-2 font-medium">Zone / Role</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-200">
          {interfaces.map((i, idx) => (
            <tr key={`${i.name}-${idx}`}>
              <td className="px-4 py-2 font-mono text-zinc-900">{i.name}</td>
              <td className="px-4 py-2 font-mono text-zinc-700">{i.ip ?? "—"}</td>
              <td className="px-4 py-2 font-mono text-zinc-600">{i.vlan_id ?? "—"}</td>
              <td className="px-4 py-2 text-zinc-600">{i.zone ?? i.role ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </SimpleSection>

      <SimpleSection title="Security Zones" empty={zones.length === 0}>
        <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
          <tr>
            <th className="px-4 py-2 font-medium">Zone</th>
            <th className="px-4 py-2 font-medium">Interfaces</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-200">
          {zones.map((z, idx) => (
            <tr key={`${z.name}-${idx}`}>
              <td className="px-4 py-2 font-mono text-zinc-900">{z.name}</td>
              <td className="px-4 py-2">
                <Chips items={z.interfaces} max={6} />
              </td>
            </tr>
          ))}
        </tbody>
      </SimpleSection>

      <SimpleSection title="Static Routes" empty={routes.length === 0}>
        <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
          <tr>
            <th className="px-4 py-2 font-medium">Destination</th>
            <th className="px-4 py-2 font-medium">Gateway</th>
            <th className="px-4 py-2 font-medium">Interface</th>
            <th className="px-4 py-2 font-medium text-right">Metric</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-200">
          {routes.map((r, idx) => (
            <tr key={idx}>
              <td className="px-4 py-2 font-mono text-zinc-900">{r.destination}</td>
              <td className="px-4 py-2 font-mono text-zinc-700">{r.gateway ?? "—"}</td>
              <td className="px-4 py-2 font-mono text-zinc-600">{r.interface ?? "—"}</td>
              <td className="px-4 py-2 font-mono text-right text-zinc-600">
                {r.distance ?? "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </SimpleSection>

      <SimpleSection title="VPN (IKE / IPsec)" empty={vpnRows.length === 0}>
        <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
          <tr>
            <th className="px-4 py-2 font-medium">Type</th>
            <th className="px-4 py-2 font-medium">Name</th>
            <th className="px-4 py-2 font-medium">Peer / Gateway</th>
            <th className="px-4 py-2 font-medium">Details</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-200">
          {vpnRows.map((v, idx) => (
            <tr key={`${v.name}-${idx}`}>
              <td className="px-4 py-2 text-zinc-600">{v.kind}</td>
              <td className="px-4 py-2 font-mono text-zinc-900">{v.name}</td>
              <td className="px-4 py-2 font-mono text-zinc-700">{v.peer}</td>
              <td className="px-4 py-2 text-zinc-600">{v.detail}</td>
            </tr>
          ))}
        </tbody>
      </SimpleSection>
    </div>
  );
}

function SimpleSection({
  title,
  empty,
  children,
}: {
  title: string;
  empty: boolean;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
      <div className="px-4 py-3 border-b border-zinc-200">
        <h3 className="text-sm font-semibold text-zinc-950">{title}</h3>
      </div>
      {empty ? (
        <div className="px-4 py-6 text-xs text-zinc-400">None parsed</div>
      ) : (
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left text-xs">{children}</table>
        </div>
      )}
    </section>
  );
}
