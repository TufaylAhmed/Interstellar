"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AddressesTable,
  NatTable,
  NetworkView,
  RulesTable,
  ServicesTable,
} from "@/components/DataTables";
import { DrawerState, EditorDrawer } from "@/components/EditorDrawer";
import { ExportPanel } from "@/components/ExportPanel";
import { ImportPanel } from "@/components/ImportPanel";
import { Sidebar } from "@/components/Sidebar";
import {
  API_BASE,
  AddressObject,
  ProjectListItem,
  SecurityRule,
  ServiceObject,
  WorkspaceProjectView,
} from "@/components/types";

type TabId = "sources" | "addresses" | "services" | "rules" | "nat" | "network" | "export";

async function api<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, opts);
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg =
      typeof data === "object" && data && "error" in data
        ? String((data as { error: unknown }).error)
        : res.statusText || "Request failed";
    throw new Error(msg);
  }
  return data as T;
}

export default function WorkspacePage() {
  const [projects, setProjects] = useState<ProjectListItem[]>([]);
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [project, setProject] = useState<WorkspaceProjectView | null>(null);
  const [dirty, setDirty] = useState(false);
  const [tab, setTab] = useState<TabId>("sources");
  const [drawer, setDrawer] = useState<DrawerState>({ kind: "closed" });
  const [notice, setNotice] = useState<{ msg: string; err: boolean } | null>(null);

  function showNotice(msg: string, err = false) {
    setNotice({ msg, err });
  }

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 3200);
    return () => clearTimeout(t);
  }, [notice]);

  const refreshList = useCallback(async () => {
    const list = await api<ProjectListItem[]>("/api/workspace/projects");
    setProjects(list);
  }, []);

  useEffect(() => {
    refreshList().catch((e: Error) => showNotice(e.message, true));
  }, [refreshList]);

  async function selectProject(id: string) {
    if (dirty && !confirm("Discard unsaved edits?")) return;
    try {
      const p = await api<WorkspaceProjectView>(`/api/workspace/projects/${id}`);
      setCurrentId(id);
      setProject(p);
      setDirty(false);
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function createProject(name: string) {
    try {
      const p = await api<WorkspaceProjectView>("/api/workspace/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name }),
      });
      setCurrentId(p.id);
      setProject(p);
      setDirty(false);
      setTab("sources");
      await refreshList();
      showNotice(`Created "${p.name}"`);
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function renameProject() {
    if (!project) return;
    const next = prompt("Project name:", project.name);
    if (!next || !next.trim() || next.trim() === project.name) return;
    try {
      const p = await api<WorkspaceProjectView>(`/api/workspace/projects/${project.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: next.trim() }),
      });
      setProject(p);
      await refreshList();
      showNotice("Project renamed");
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function importConfig(opts: {
    file: File;
    vendor: string;
    zoneMap: string;
    dedup: boolean;
  }) {
    if (!currentId) return;
    const fd = new FormData();
    fd.append("file", opts.file);
    fd.append("vendor", opts.vendor || "auto");
    fd.append("filename", opts.file.name);
    if (opts.zoneMap.trim()) fd.append("zone_map", opts.zoneMap.trim());
    if (opts.dedup) fd.append("dedup", "true");
    try {
      const res = await api<{ source: { filename: string; vendor: string }; project: WorkspaceProjectView }>(
        `/api/workspace/projects/${currentId}/import`,
        { method: "POST", body: fd }
      );
      setProject(res.project);
      setDirty(false);
      await refreshList();
      showNotice(`Imported ${res.source.filename} (${res.source.vendor})`);
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function saveEdits() {
    if (!project) return;
    try {
      const p = await api<WorkspaceProjectView>(`/api/workspace/projects/${project.id}/document`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ document: project.document }),
      });
      setProject(p);
      setDirty(false);
      await refreshList();
      showNotice("Changes saved");
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function runDedup() {
    if (!project) return;
    if (dirty && !confirm("Deduplication runs on the last saved document. Continue?")) return;
    try {
      const p = await api<WorkspaceProjectView>(`/api/workspace/projects/${project.id}/dedup`, {
        method: "POST",
      });
      setProject(p);
      setDirty(false);
      await refreshList();
      showNotice("Deduplication complete");
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function deleteProject() {
    if (!project) return;
    if (!confirm(`Delete "${project.name}" permanently?`)) return;
    try {
      await api(`/api/workspace/projects/${project.id}`, { method: "DELETE" });
      setCurrentId(null);
      setProject(null);
      setDirty(false);
      await refreshList();
      showNotice("Project deleted");
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  async function previewExport(fmt: "xml" | "set" | "ir") {
    if (!project) return;
    try {
      const res = await fetch(`${API_BASE}/api/workspace/projects/${project.id}/export/${fmt}`);
      const text = await res.text();
      setDrawer({ kind: "preview", title: `Preview: ${fmt.toUpperCase()}`, content: text });
    } catch (e) {
      showNotice((e as Error).message, true);
    }
  }

  function saveAddress(index: number | null, item: AddressObject) {
    if (!project) return;
    const next = [...project.document.addresses];
    if (index === null) next.unshift(item);
    else next[index] = item;
    setProject({
      ...project,
      summary: { ...project.summary, addresses: next.length },
      document: { ...project.document, addresses: next },
    });
    setDirty(true);
    setDrawer({ kind: "closed" });
  }

  function deleteAddress(index: number) {
    if (!project) return;
    const next = project.document.addresses.filter((_, i) => i !== index);
    setProject({
      ...project,
      summary: { ...project.summary, addresses: next.length },
      document: { ...project.document, addresses: next },
    });
    setDirty(true);
  }

  function saveService(index: number | null, item: ServiceObject) {
    if (!project) return;
    const next = [...project.document.services];
    if (index === null) next.unshift(item);
    else next[index] = item;
    setProject({
      ...project,
      summary: { ...project.summary, services: next.length },
      document: { ...project.document, services: next },
    });
    setDirty(true);
    setDrawer({ kind: "closed" });
  }

  function deleteService(index: number) {
    if (!project) return;
    const next = project.document.services.filter((_, i) => i !== index);
    setProject({
      ...project,
      summary: { ...project.summary, services: next.length },
      document: { ...project.document, services: next },
    });
    setDirty(true);
  }

  function saveRule(index: number | null, item: SecurityRule) {
    if (!project) return;
    const next = [...project.document.security_rules];
    if (index === null) next.unshift(item);
    else next[index] = item;
    setProject({
      ...project,
      summary: { ...project.summary, security_rules: next.length },
      document: { ...project.document, security_rules: next },
    });
    setDirty(true);
    setDrawer({ kind: "closed" });
  }

  function deleteRule(index: number) {
    if (!project) return;
    const next = project.document.security_rules.filter((_, i) => i !== index);
    setProject({
      ...project,
      summary: { ...project.summary, security_rules: next.length },
      document: { ...project.document, security_rules: next },
    });
    setDirty(true);
  }

  const tabs: { id: TabId; label: string }[] = [
    { id: "sources", label: "Sources" },
    { id: "addresses", label: "Addresses" },
    { id: "services", label: "Services" },
    { id: "rules", label: "Security Rules" },
    { id: "nat", label: "NAT" },
    { id: "network", label: "Network" },
    { id: "export", label: "Export & Audit" },
  ];

  return (
    <div className="min-h-screen flex bg-white text-zinc-950">
      <Sidebar
        projects={projects}
        currentId={currentId}
        onSelect={selectProject}
        onCreate={createProject}
      />

      <main className="flex-1 min-w-0 px-8 py-6 max-w-7xl">
        {!project ? (
          <div className="h-[75vh] flex items-center justify-center">
            <div className="max-w-md rounded-lg border border-zinc-200 bg-zinc-50 p-7">
              <h1 className="text-base font-semibold text-zinc-950">Migration workspace</h1>
              <p className="text-xs text-zinc-600 mt-2 leading-relaxed">
                Create a project on the left, then drop any Fortinet, Cisco ASA, Check Point,
                Juniper SRX, or PAN-OS backup. Interstellar automatically detects the source format
                and exports clean PAN-OS XML or CLI commands.
              </p>
            </div>
          </div>
        ) : (
          <div>
            <header className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-zinc-200">
              <div>
                <div className="flex items-center gap-2.5">
                  <h1 className="text-lg font-semibold tracking-tight text-zinc-950">
                    {project.name}
                  </h1>
                  <button
                    type="button"
                    onClick={renameProject}
                    className="text-xs text-zinc-500 hover:text-zinc-900 cursor-pointer"
                  >
                    Rename
                  </button>
                  {dirty && (
                    <span className="text-[11px] font-medium text-amber-700">
                      · Unsaved edits
                    </span>
                  )}
                </div>
                <div className="text-xs text-zinc-500 mt-1">
                  Vendor: {project.summary.vendor} · Updated{" "}
                  {new Date(project.updated_at).toLocaleString()}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!dirty}
                  onClick={saveEdits}
                  className="rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                >
                  Save edits
                </button>
                <button
                  type="button"
                  onClick={runDedup}
                  className="rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 cursor-pointer"
                >
                  Deduplicate
                </button>
                <button
                  type="button"
                  onClick={deleteProject}
                  className="rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 cursor-pointer"
                >
                  Delete
                </button>
              </div>
            </header>

            <div className="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-9 gap-2 my-5">
              {[
                ["Sources", project.sources.length],
                ["Addresses", project.summary.addresses],
                ["Groups", project.summary.address_groups],
                ["Services", project.summary.services],
                ["Rules", project.summary.security_rules],
                ["NAT", project.summary.nat_rules],
                ["Interfaces", project.summary.interfaces ?? 0],
                ["Zones", project.summary.zones ?? 0],
                ["Routes", project.summary.static_routes ?? 0],
              ].map(([label, val]) => (
                <div
                  key={String(label)}
                  className="rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2"
                >
                  <div className="text-sm font-semibold text-zinc-950 tabular-nums">
                    {Number(val).toLocaleString()}
                  </div>
                  <div className="text-[11px] text-zinc-500">{label}</div>
                </div>
              ))}
            </div>

            <nav className="flex gap-1 border-b border-zinc-200 mb-6 overflow-x-auto">
              {tabs.map((t) => {
                const active = tab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTab(t.id)}
                    className={`px-3 py-2 text-xs font-medium border-b-2 whitespace-nowrap transition-colors cursor-pointer ${
                      active
                        ? "border-zinc-900 text-zinc-950"
                        : "border-transparent text-zinc-500 hover:text-zinc-900"
                    }`}
                  >
                    {t.label}
                  </button>
                );
              })}
            </nav>

            {tab === "sources" && (
              <ImportPanel sources={project.sources} onImport={importConfig} />
            )}

            {tab === "addresses" && (
              <AddressesTable
                addresses={project.document.addresses}
                onAdd={() =>
                  setDrawer({
                    kind: "address",
                    index: null,
                    item: {
                      name: `addr_${project.document.addresses.length + 1}`,
                      value: { kind: "ip_netmask", value: "10.0.0.0/24" },
                    },
                  })
                }
                onEdit={(idx) =>
                  setDrawer({
                    kind: "address",
                    index: idx,
                    item: project.document.addresses[idx],
                  })
                }
                onDelete={deleteAddress}
              />
            )}

            {tab === "services" && (
              <ServicesTable
                services={project.document.services}
                onAdd={() =>
                  setDrawer({
                    kind: "service",
                    index: null,
                    item: {
                      name: `svc_${project.document.services.length + 1}`,
                      value: { kind: "tcp", port: "443" },
                    },
                  })
                }
                onEdit={(idx) =>
                  setDrawer({
                    kind: "service",
                    index: idx,
                    item: project.document.services[idx],
                  })
                }
                onDelete={deleteService}
              />
            )}

            {tab === "rules" && (
              <RulesTable
                rules={project.document.security_rules}
                onAdd={() =>
                  setDrawer({
                    kind: "rule",
                    index: null,
                    item: {
                      name: `rule_${project.document.security_rules.length + 1}`,
                      from_zones: ["any"],
                      to_zones: ["any"],
                      source: ["any"],
                      destination: ["any"],
                      application: ["any"],
                      service: ["any"],
                      action: "allow",
                      disabled: false,
                      log_start: false,
                      log_end: true,
                    },
                  })
                }
                onEdit={(idx) =>
                  setDrawer({
                    kind: "rule",
                    index: idx,
                    item: project.document.security_rules[idx],
                  })
                }
                onDelete={deleteRule}
              />
            )}

            {tab === "nat" && <NatTable natRules={project.document.nat_rules} />}

            {tab === "network" && <NetworkView doc={project.document} />}

            {tab === "export" && (
              <ExportPanel
                projectId={project.id}
                validation={project.validation}
                analysis={project.analysis}
                reportMarkdown={project.report_markdown}
                onPreview={previewExport}
              />
            )}
          </div>
        )}
      </main>

      <EditorDrawer
        drawer={drawer}
        onClose={() => setDrawer({ kind: "closed" })}
        onSaveAddress={saveAddress}
        onSaveService={saveService}
        onSaveRule={saveRule}
      />

      {notice && (
        <div
          role="status"
          className={`fixed bottom-4 right-4 z-50 rounded-md px-3.5 py-2 text-xs font-medium shadow-md ${
            notice.err ? "bg-red-700 text-white" : "bg-zinc-900 text-white"
          }`}
        >
          {notice.msg}
        </div>
      )}
    </div>
  );
}
