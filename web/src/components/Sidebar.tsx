"use client";

import { FormEvent, useState } from "react";
import { ProjectListItem } from "./types";

interface SidebarProps {
  projects: ProjectListItem[];
  currentId: string | null;
  onSelect: (id: string) => void;
  onCreate: (name: string) => Promise<void>;
}

export function Sidebar({ projects, currentId, onSelect, onCreate }: SidebarProps) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    try {
      await onCreate(trimmed);
      setName("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <aside className="w-60 shrink-0 border-r border-zinc-200 bg-zinc-50 flex flex-col min-h-screen">
      <div className="p-4 border-b border-zinc-200">
        <div className="text-sm font-semibold tracking-tight text-zinc-950">
          Interstellar
        </div>
        <div className="text-xs text-zinc-500 mt-0.5">
          Policy Migration
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-2">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="New project name"
            className="w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-950 placeholder:text-zinc-400 focus:border-zinc-900 focus:outline-none"
          />
          <button
            type="submit"
            disabled={busy || !name.trim()}
            className="w-full rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
          >
            {busy ? "Creating…" : "New project"}
          </button>
        </form>
      </div>

      <div className="px-4 pt-3 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
        Projects
      </div>

      <ul className="flex-1 overflow-y-auto px-2 pb-4 space-y-0.5">
        {projects.length === 0 ? (
          <li className="px-2 py-2 text-xs text-zinc-400">No projects yet</li>
        ) : (
          projects.map((p) => {
            const active = p.id === currentId;
            return (
              <li key={p.id}>
                <button
                  type="button"
                  onClick={() => onSelect(p.id)}
                  className={`w-full text-left rounded-md px-2.5 py-2 transition-colors cursor-pointer ${
                    active
                      ? "bg-white border border-zinc-200 text-zinc-950 shadow-xs"
                      : "border border-transparent text-zinc-700 hover:bg-zinc-100"
                  }`}
                >
                  <div className="text-xs font-medium truncate">{p.name}</div>
                  <div className="text-[11px] text-zinc-500 mt-0.5 truncate">
                    {p.vendor} · {p.rules} rules · {p.addresses.toLocaleString()} addr
                  </div>
                </button>
              </li>
            );
          })
        )}
      </ul>
    </aside>
  );
}
