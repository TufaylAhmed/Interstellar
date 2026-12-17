"use client";

import { useEffect, useState } from "react";
import {
  AddressObject,
  RuleAction,
  SecurityRule,
  ServiceObject,
  formatAddressValue,
  formatServiceValue,
} from "./types";

export type DrawerState =
  | { kind: "closed" }
  | { kind: "address"; index: number | null; item: AddressObject }
  | { kind: "service"; index: number | null; item: ServiceObject }
  | { kind: "rule"; index: number | null; item: SecurityRule }
  | { kind: "preview"; title: string; content: string };

interface EditorDrawerProps {
  drawer: DrawerState;
  onClose: () => void;
  onSaveAddress: (index: number | null, item: AddressObject) => void;
  onSaveService: (index: number | null, item: ServiceObject) => void;
  onSaveRule: (index: number | null, item: SecurityRule) => void;
}

export function EditorDrawer({
  drawer,
  onClose,
  onSaveAddress,
  onSaveService,
  onSaveRule,
}: EditorDrawerProps) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("ip_netmask");
  const [val, setVal] = useState("");
  const [desc, setDesc] = useState("");

  const [fromZones, setFromZones] = useState("");
  const [toZones, setToZones] = useState("");
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [svc, setSvc] = useState("");
  const [action, setAction] = useState<RuleAction>("allow");
  const [disabled, setDisabled] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setCopied(false);
    if (drawer.kind === "address") {
      setName(drawer.item.name);
      setKind(drawer.item.value.kind);
      setVal(formatAddressValue(drawer.item));
      setDesc(drawer.item.description ?? "");
    } else if (drawer.kind === "service") {
      setName(drawer.item.name);
      setKind(drawer.item.value.kind);
      setVal(formatServiceValue(drawer.item));
      setDesc(drawer.item.description ?? "");
    } else if (drawer.kind === "rule") {
      setName(drawer.item.name);
      setFromZones(drawer.item.from_zones.join(", "));
      setToZones(drawer.item.to_zones.join(", "));
      setSrc(drawer.item.source.join(", "));
      setDst(drawer.item.destination.join(", "));
      setSvc(drawer.item.service.join(", "));
      setAction(drawer.item.action);
      setDisabled(drawer.item.disabled);
      setDesc(drawer.item.description ?? "");
    }
  }, [drawer]);

  if (drawer.kind === "closed") return null;

  function parseCsv(s: string): string[] {
    const arr = s
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    return arr.length ? arr : ["any"];
  }

  function submitAddress() {
    if (drawer.kind !== "address" || !name.trim()) return;
    let value: AddressObject["value"];
    if (kind === "ip_range") {
      const [from = "", to = ""] = val.split("-");
      value = { kind: "ip_range", from: from.trim(), to: to.trim() };
    } else if (kind === "fqdn") {
      value = { kind: "fqdn", value: val.trim() };
    } else if (kind === "ip_wildcard") {
      const [ip = "", mask = "255.255.255.255"] = val.split("/");
      value = { kind: "ip_wildcard", ip: ip.trim(), mask: mask.trim() };
    } else if (kind === "country") {
      value = { kind: "country", code: val.trim() };
    } else if (kind === "mac") {
      value = { kind: "mac", value: val.trim() };
    } else if (kind === "dynamic") {
      value = { kind: "dynamic", sub_type: val.trim() };
    } else {
      value = { kind: "ip_netmask", value: val.trim() };
    }
    onSaveAddress(drawer.index, {
      ...drawer.item,
      name: name.trim(),
      value,
      description: desc.trim() || undefined,
    });
  }

  function submitService() {
    if (drawer.kind !== "service" || !name.trim()) return;
    let value: ServiceObject["value"];
    if (kind === "udp") value = { kind: "udp", port: val.trim() };
    else if (kind === "tcp_udp") value = { kind: "tcp_udp", port: val.trim() };
    else if (kind === "icmp") value = { kind: "icmp" };
    else if (kind === "any") value = { kind: "any" };
    else value = { kind: "tcp", port: val.trim() };
    onSaveService(drawer.index, {
      ...drawer.item,
      name: name.trim(),
      value,
      description: desc.trim() || undefined,
    });
  }

  function submitRule() {
    if (drawer.kind !== "rule" || !name.trim()) return;
    onSaveRule(drawer.index, {
      ...drawer.item,
      name: name.trim(),
      from_zones: parseCsv(fromZones),
      to_zones: parseCsv(toZones),
      source: parseCsv(src),
      destination: parseCsv(dst),
      service: parseCsv(svc),
      action,
      disabled,
      description: desc.trim() || undefined,
    });
  }

  const title =
    drawer.kind === "preview"
      ? drawer.title
      : drawer.index === null
        ? `Add ${drawer.kind}`
        : `Edit ${drawer.kind}`;

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-zinc-950/25" onClick={onClose} />
      <aside className="relative z-10 w-full max-w-lg bg-white border-l border-zinc-200 flex flex-col h-full">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-zinc-200">
          <h2 className="text-sm font-semibold text-zinc-950">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            className="text-xs text-zinc-500 hover:text-zinc-950 px-2 py-1 rounded border border-zinc-200 cursor-pointer"
          >
            Close
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {drawer.kind === "preview" && (
            <pre className="rounded-md border border-zinc-200 bg-zinc-50 p-3.5 font-mono text-xs text-zinc-800 whitespace-pre-wrap break-all overflow-x-auto">
              {drawer.content.length > 200_000
                ? drawer.content.slice(0, 200_000) + "\n\n…(truncated preview; download for full file)"
                : drawer.content}
            </pre>
          )}

          {drawer.kind === "address" && (
            <>
              <Field label="Name" value={name} onChange={setName} mono />
              <div>
                <label className="block text-xs font-medium text-zinc-700 mb-1">Type</label>
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                  className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950"
                >
                  {["ip_netmask", "ip_range", "fqdn", "ip_wildcard", "country", "mac", "dynamic"].map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </div>
              <Field label="Value" value={val} onChange={setVal} mono />
              <Field label="Description" value={desc} onChange={setDesc} />
            </>
          )}

          {drawer.kind === "service" && (
            <>
              <Field label="Name" value={name} onChange={setName} mono />
              <div>
                <label className="block text-xs font-medium text-zinc-700 mb-1">Protocol</label>
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                  className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950"
                >
                  {["tcp", "udp", "tcp_udp", "icmp", "any"].map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </div>
              <Field label="Port / Range" value={val} onChange={setVal} mono />
              <Field label="Description" value={desc} onChange={setDesc} />
            </>
          )}

          {drawer.kind === "rule" && (
            <>
              <Field label="Rule Name" value={name} onChange={setName} mono />
              <Field label="From Zones (comma-separated)" value={fromZones} onChange={setFromZones} mono />
              <Field label="To Zones (comma-separated)" value={toZones} onChange={setToZones} mono />
              <Field label="Source" value={src} onChange={setSrc} mono />
              <Field label="Destination" value={dst} onChange={setDst} mono />
              <Field label="Service" value={svc} onChange={setSvc} mono />
              <div>
                <label className="block text-xs font-medium text-zinc-700 mb-1">Action</label>
                <select
                  value={action}
                  onChange={(e) => setAction(e.target.value as RuleAction)}
                  className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950"
                >
                  {["allow", "deny", "drop", "reset_client", "reset_server", "reset_both"].map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </div>
              <Field label="Description" value={desc} onChange={setDesc} />
              <label className="flex items-center gap-2 text-xs text-zinc-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={disabled}
                  onChange={(e) => setDisabled(e.target.checked)}
                  className="rounded border-zinc-300"
                />
                Rule disabled
              </label>
            </>
          )}
        </div>

        <div className="px-5 py-3.5 border-t border-zinc-200 flex justify-end gap-2">
          {drawer.kind === "preview" ? (
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(drawer.content);
                setCopied(true);
              }}
              className="rounded-md bg-zinc-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 cursor-pointer"
            >
              {copied ? "Copied" : "Copy to clipboard"}
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={onClose}
                className="rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  if (drawer.kind === "address") submitAddress();
                  else if (drawer.kind === "service") submitService();
                  else if (drawer.kind === "rule") submitRule();
                }}
                className="rounded-md bg-zinc-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 cursor-pointer"
              >
                Apply
              </button>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}

function Field({
  label,
  value,
  onChange,
  mono,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  mono?: boolean;
}) {
  return (
    <div>
      <label className="block text-xs font-medium text-zinc-700 mb-1">{label}</label>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={`w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none ${
          mono ? "font-mono" : ""
        }`}
      />
    </div>
  );
}
