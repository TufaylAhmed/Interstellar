"use client";

import { DragEvent, useRef, useState } from "react";
import { SourceConfig } from "./types";

interface ImportPanelProps {
  sources: SourceConfig[];
  onImport: (opts: {
    file: File;
    vendor: string;
    zoneMap: string;
    dedup: boolean;
  }) => Promise<void>;
}

export function ImportPanel({ sources, onImport }: ImportPanelProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [vendor, setVendor] = useState("auto");
  const [zoneMap, setZoneMap] = useState("");
  const [dedup, setDedup] = useState(true);
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState(false);

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragOver(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) setFile(dropped);
  }

  async function handleUpload() {
    if (!file || busy) return;
    setBusy(true);
    try {
      await onImport({ file, vendor, zoneMap, dedup });
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-zinc-200 bg-white p-5">
        <div className="mb-4">
          <h2 className="text-sm font-semibold text-zinc-950">Import configuration</h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Drop a firewall config or backup file — source vendor is detected automatically.
          </p>
        </div>

        <div
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          className={`rounded-md border border-dashed px-4 py-8 text-center cursor-pointer transition-colors ${
            dragOver
              ? "border-zinc-900 bg-zinc-100"
              : "border-zinc-300 bg-zinc-50 hover:border-zinc-400"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            className="sr-only"
            accept=".conf,.cfg,.xml,.json,.set,.txt,.clish"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
          <div className="text-xs font-medium text-zinc-900">
            {file ? file.name : "Drop config file here, or click to browse"}
          </div>
          <div className="text-[11px] text-zinc-500 mt-1">
            {file
              ? `${(file.size / 1024).toFixed(1)} KB selected`
              : "Supports FortiOS, Cisco ASA, Check Point, Juniper SRX, and PAN-OS"}
          </div>
        </div>

        <details className="mt-3 rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium text-zinc-700 select-none">
            Advanced import options
          </summary>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3 items-end">
            <div>
              <label className="block text-[11px] font-medium text-zinc-600 mb-1">
                Zone map
              </label>
              <input
                type="text"
                value={zoneMap}
                onChange={(e) => setZoneMap(e.target.value)}
                placeholder="wan1=untrust, internal=trust"
                className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-zinc-600 mb-1">
                Source vendor override
              </label>
              <select
                value={vendor}
                onChange={(e) => setVendor(e.target.value)}
                className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 focus:border-zinc-900 focus:outline-none"
              >
                <option value="auto">Auto-detect</option>
                <option value="fortinet">Fortinet FortiGate</option>
                <option value="cisco">Cisco ASA</option>
                <option value="checkpoint">Check Point</option>
                <option value="juniper">Juniper SRX</option>
                <option value="panos">PAN-OS</option>
              </select>
            </div>
            <label className="flex items-center gap-2 text-xs text-zinc-700 pb-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={dedup}
                onChange={(e) => setDedup(e.target.checked)}
                className="rounded border-zinc-300"
              />
              Deduplicate identical objects
            </label>
          </div>
        </details>

        <div className="mt-4 flex items-center justify-between gap-3">
          <span className="text-xs text-zinc-500">
            {file ? "Ready to parse and merge" : "No file selected"}
          </span>
          <button
            type="button"
            disabled={!file || busy}
            onClick={handleUpload}
            className="rounded-md bg-zinc-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
          >
            {busy ? "Importing…" : "Import"}
          </button>
        </div>
      </section>

      <section className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200">
          <h3 className="text-sm font-semibold text-zinc-950">Imported sources</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Filename</th>
                <th className="px-4 py-2.5 font-medium">Detected vendor</th>
                <th className="px-4 py-2.5 font-medium">Imported</th>
                <th className="px-4 py-2.5 font-medium text-right">Rules</th>
                <th className="px-4 py-2.5 font-medium text-right">Addresses</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {sources.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-zinc-400">
                    No configurations imported yet
                  </td>
                </tr>
              ) : (
                sources.map((s) => (
                  <tr key={s.id} className="hover:bg-zinc-50">
                    <td className="px-4 py-2.5 font-mono text-zinc-900">{s.filename}</td>
                    <td className="px-4 py-2.5 text-zinc-700">{s.vendor}</td>
                    <td className="px-4 py-2.5 text-zinc-500">
                      {new Date(s.imported_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 text-right tabular-nums text-zinc-700">
                      {s.summary?.security_rules ?? "—"}
                    </td>
                    <td className="px-4 py-2.5 text-right tabular-nums text-zinc-700">
                      {s.summary?.addresses?.toLocaleString() ?? "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
