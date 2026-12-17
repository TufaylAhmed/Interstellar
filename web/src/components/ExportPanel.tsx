"use client";

import { useMemo, useState } from "react";
import { API_BASE, AnalysisReport, ValidationReport } from "./types";

const PAGE_SIZE = 100;

export function ExportPanel({
  projectId,
  validation,
  analysis,
  reportMarkdown,
  onPreview,
}: {
  projectId: string;
  validation: ValidationReport;
  analysis: AnalysisReport;
  reportMarkdown: string;
  onPreview: (fmt: "xml" | "set" | "ir") => void;
}) {
  const [sevFilter, setSevFilter] = useState<"all" | "error" | "warning" | "info">("all");
  const [page, setPage] = useState(0);
  const [showMd, setShowMd] = useState(false);

  const issues = validation.issues ?? [];
  const errCount = issues.filter((i) => i.severity === "error").length;
  const warnCount = issues.filter((i) => i.severity === "warning").length;
  const infoCount = issues.filter((i) => i.severity === "info").length;

  const filteredIssues = useMemo(
    () => (sevFilter === "all" ? issues : issues.filter((i) => i.severity === sevFilter)),
    [issues, sevFilter]
  );
  const totalPages = Math.max(1, Math.ceil(filteredIssues.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages - 1);
  const pageIssues = filteredIssues.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  const targets: {
    id: "xml" | "set" | "ir";
    title: string;
    ext: string;
    desc: string;
  }[] = [
    {
      id: "xml",
      title: "PAN-OS XML",
      ext: ".xml",
      desc: "CIDR-normalized objects, split TCP/UDP service groups, zones, routes, security & NAT rules.",
    },
    {
      id: "set",
      title: "PAN-OS CLI Set",
      ext: ".set.txt",
      desc: "Palo Alto CLI set commands ready for terminal paste or automation scripts.",
    },
    {
      id: "ir",
      title: "Normalized IR (JSON)",
      ext: ".json",
      desc: "Vendor-neutral intermediate policy document across all objects and topology.",
    },
  ];

  const hygieneBoxes = [
    { label: "Unused addresses", items: analysis.unused_addresses ?? [] },
    { label: "Unused services", items: analysis.unused_services ?? [] },
    {
      label: "Shadowed rules",
      items: (analysis.shadowed_rules ?? []).map((h) => `${h.earlier} → ${h.later}`),
    },
    { label: "Broad allows", items: analysis.broad_allows ?? [] },
    {
      label: "Duplicate rules",
      items: (analysis.duplicate_rules ?? []).map(([a, b]) => `${a} ≡ ${b}`),
    },
  ];

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-zinc-200 bg-white p-5">
        <div className="mb-4">
          <h2 className="text-sm font-semibold text-zinc-950">Target export format</h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Download or preview the converted configuration.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {targets.map((t) => (
            <div
              key={t.id}
              className="rounded-md border border-zinc-200 bg-zinc-50 p-4 flex flex-col justify-between gap-3"
            >
              <div>
                <div className="text-xs font-semibold text-zinc-950">{t.title}</div>
                <p className="text-[11.5px] text-zinc-600 mt-1">{t.desc}</p>
              </div>
              <div className="flex items-center gap-2">
                <a
                  href={`${API_BASE}/api/workspace/projects/${projectId}/export/${t.id}`}
                  className="rounded-md bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-zinc-800"
                >
                  Download {t.ext}
                </a>
                <button
                  type="button"
                  onClick={() => onPreview(t.id)}
                  className="rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 cursor-pointer"
                >
                  Preview
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-zinc-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-950">Validation</h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              <span className={errCount ? "text-red-700 font-medium" : "text-emerald-700 font-medium"}>
                {errCount} errors
              </span>
              {" · "}
              <span className={warnCount ? "text-amber-700 font-medium" : "text-zinc-600"}>
                {warnCount} warnings
              </span>
              {" · "}
              <span>{infoCount} info</span>
            </p>
          </div>
          <div className="flex items-center gap-3">
            <select
              value={sevFilter}
              onChange={(e) => {
                setSevFilter(e.target.value as typeof sevFilter);
                setPage(0);
              }}
              className="rounded-md border border-zinc-300 bg-white px-2.5 py-1 text-xs text-zinc-800"
            >
              <option value="all">All severities</option>
              <option value="error">Errors</option>
              <option value="warning">Warnings</option>
              <option value="info">Info</option>
            </select>
            <div className="flex items-center gap-1.5 text-xs text-zinc-500">
              <span>
                {safePage + 1}/{totalPages}
              </span>
              <button
                type="button"
                disabled={safePage <= 0}
                onClick={() => setPage(safePage - 1)}
                className="rounded border border-zinc-200 px-2 py-1 disabled:opacity-40 cursor-pointer"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={safePage + 1 >= totalPages}
                onClick={() => setPage(safePage + 1)}
                className="rounded border border-zinc-200 px-2 py-1 disabled:opacity-40 cursor-pointer"
              >
                Next
              </button>
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-50 border-b border-zinc-200 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">Code</th>
                <th className="px-4 py-2 font-medium">Object</th>
                <th className="px-4 py-2 font-medium">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200">
              {pageIssues.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-zinc-400">
                    No validation issues
                  </td>
                </tr>
              ) : (
                pageIssues.map((i, idx) => (
                  <tr key={`${i.code}-${idx}`} className="hover:bg-zinc-50">
                    <td className="px-4 py-2 font-medium">
                      <span
                        className={
                          i.severity === "error"
                            ? "text-red-700"
                            : i.severity === "warning"
                              ? "text-amber-700"
                              : "text-zinc-500"
                        }
                      >
                        {i.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2 font-mono text-zinc-800">{i.code}</td>
                    <td className="px-4 py-2 font-mono text-zinc-600">{i.object ?? "—"}</td>
                    <td className="px-4 py-2 text-zinc-700">{i.message}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-lg border border-zinc-200 bg-white p-5">
        <div className="flex items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-zinc-950">Policy hygiene</h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Unused objects, CIDR/cross-action shadowing, broad allows, and duplicates.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowMd((v) => !v)}
            className="rounded-md border border-zinc-300 bg-white px-2.5 py-1 text-xs font-medium text-zinc-700 hover:bg-zinc-50 cursor-pointer"
          >
            {showMd ? "Hide Markdown" : "Markdown report"}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {hygieneBoxes.map((b) => (
            <div key={b.label} className="rounded-md border border-zinc-200 bg-zinc-50 p-3">
              <div className="text-[11px] font-medium text-zinc-500">{b.label}</div>
              <div className="text-lg font-semibold text-zinc-950 tabular-nums mt-0.5">
                {b.items.length.toLocaleString()}
              </div>
              {b.items.length > 0 && (
                <ul className="mt-2 space-y-0.5 max-h-24 overflow-y-auto font-mono text-[11px] text-zinc-600">
                  {b.items.slice(0, 15).map((item, idx) => (
                    <li key={idx} className="truncate">
                      {item}
                    </li>
                  ))}
                  {b.items.length > 15 && (
                    <li className="font-sans text-zinc-400">+{b.items.length - 15} more</li>
                  )}
                </ul>
              )}
            </div>
          ))}
        </div>

        {showMd && (
          <pre className="mt-4 rounded-md border border-zinc-200 bg-zinc-50 p-3.5 font-mono text-xs text-zinc-800 whitespace-pre-wrap max-h-96 overflow-y-auto">
            {reportMarkdown}
          </pre>
        )}
      </section>
    </div>
  );
}
