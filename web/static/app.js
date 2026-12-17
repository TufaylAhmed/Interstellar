(() => {
  const PAGE_SIZE = 100;
  const state = {
    projects: [],
    currentId: null,
    project: null,
    dirty: false,
    selectedFile: null,
    filters: { addr: "", svc: "", rule: "", nat: "", val: "all" },
    pages: { addr: 0, svc: 0, rule: 0, nat: 0, val: 0 },
  };

  const $ = (id) => document.getElementById(id);

  function toast(msg, err = false) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.toggle("err", !!err);
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, opts);
    const ct = res.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) || res.statusText || "Request failed";
      throw new Error(msg);
    }
    return data;
  }

  // Theme
  const savedTheme = localStorage.getItem("interstellar-theme") || "light";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("theme-icon").textContent = savedTheme === "dark" ? "☀" : "☾";
  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("interstellar-theme", next);
    $("theme-icon").textContent = next === "dark" ? "☀" : "☾";
  });

  function markDirty(v = true) {
    state.dirty = v;
    $("btn-save").disabled = !v;
    $("dirty-pill").classList.toggle("hidden", !v);
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function escapeAttr(s) {
    return escapeHtml(s).replace(/'/g, "&#39;");
  }

  function renderChips(arr, maxShow = 4) {
    const list = arr || [];
    if (!list.length) return '<span class="chip">any</span>';
    const shown = list.slice(0, maxShow).map((x) => `<span class="chip" title="${escapeAttr(x)}">${escapeHtml(x)}</span>`);
    if (list.length > maxShow) {
      shown.push(`<span class="pill pill-neutral">+${list.length - maxShow}</span>`);
    }
    return `<div class="chip-list">${shown.join("")}</div>`;
  }

  function renderPager(elId, total, key, renderFn) {
    const el = $(elId);
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (state.pages[key] >= totalPages) state.pages[key] = totalPages - 1;
    if (state.pages[key] < 0) state.pages[key] = 0;
    const p = state.pages[key];
    el.innerHTML = `
      <span>${total} items · page ${p + 1}/${totalPages}</span>
      <button class="btn btn-secondary btn-sm" type="button" data-p="prev" ${p <= 0 ? "disabled" : ""}>Prev</button>
      <button class="btn btn-secondary btn-sm" type="button" data-p="next" ${p + 1 >= totalPages ? "disabled" : ""}>Next</button>
    `;
    el.querySelector('[data-p="prev"]').addEventListener("click", () => {
      if (state.pages[key] > 0) { state.pages[key]--; renderFn(); }
    });
    el.querySelector('[data-p="next"]').addEventListener("click", () => {
      if (state.pages[key] + 1 < totalPages) { state.pages[key]++; renderFn(); }
    });
  }

  // Drawer helpers
  function openDrawer(title, bodyHtml, footerHtml) {
    $("drawer-title").textContent = title;
    $("drawer-body").innerHTML = bodyHtml;
    $("drawer-footer").innerHTML = footerHtml || "";
    $("drawer-backdrop").classList.remove("hidden");
    $("drawer").classList.remove("hidden");
    $("drawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    $("drawer-backdrop").classList.add("hidden");
    $("drawer").classList.add("hidden");
    $("drawer").setAttribute("aria-hidden", "true");
  }

  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", closeDrawer);

  // Project list
  async function refreshList() {
    state.projects = await api("/api/workspace/projects");
    const ul = $("project-list");
    ul.innerHTML = "";
    if (!state.projects.length) {
      ul.innerHTML = '<li style="color:var(--text-muted);font-size:12px;padding:8px 4px;">No projects yet</li>';
      return;
    }
    for (const p of state.projects) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      if (p.id === state.currentId) btn.classList.add("active");
      btn.innerHTML = `
        <span class="proj-name">${escapeHtml(p.name)}</span>
        <span class="proj-sub">${escapeHtml(p.vendor || "unknown")} · ${p.rules} rules · ${p.addresses} addr</span>
      `;
      btn.addEventListener("click", () => openProject(p.id));
      li.appendChild(btn);
      ul.appendChild(li);
    }
  }

  async function openProject(id) {
    if (state.dirty && !confirm("Discard unsaved edits?")) return;
    const p = await api(`/api/workspace/projects/${id}`);
    state.currentId = id;
    state.project = p;
    state.pages = { addr: 0, svc: 0, rule: 0, nat: 0, val: 0 };
    markDirty(false);
    renderWorkspace();
    await refreshList();
  }

  function renderWorkspace() {
    const p = state.project;
    if (!p) {
      $("empty-state").classList.remove("hidden");
      $("workspace").classList.add("hidden");
      return;
    }
    $("empty-state").classList.add("hidden");
    $("workspace").classList.remove("hidden");
    $("project-title").textContent = p.name;
    $("project-meta").textContent = `Vendor: ${p.summary.vendor} · Updated ${new Date(p.updated_at).toLocaleString()} · ID ${p.id.slice(0, 8)}`;

    const s = p.summary;
    $("stats").innerHTML = [
      ["Sources", p.sources.length],
      ["Addresses", s.addresses],
      ["Addr Groups", s.address_groups],
      ["Services", s.services],
      ["Security Rules", s.security_rules],
      ["NAT Rules", s.nat_rules],
      ["Interfaces", s.interfaces || 0],
      ["Zones", s.zones || 0],
      ["Routes", s.static_routes || 0],
    ]
      .map(([k, v]) => `<div class="kpi"><b>${v.toLocaleString()}</b><span>${k}</span></div>`)
      .join("");

    renderSources();
    renderAddresses();
    renderServices();
    renderRules();
    renderNat();
    renderNetwork();
    renderExportAndAudit();

    $("dl-xml").href = `/api/workspace/projects/${p.id}/export/xml`;
    $("dl-set").href = `/api/workspace/projects/${p.id}/export/set`;
    $("dl-ir").href = `/api/workspace/projects/${p.id}/export/ir`;
  }

  function renderSources() {
    const body = $("sources-body");
    const sources = state.project.sources || [];
    if (!sources.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty-cell">No configurations imported yet — drop a file above to get started.</td></tr>';
      return;
    }
    body.innerHTML = sources
      .map((s) => {
        const sum = s.summary || {};
        return `<tr>
          <td class="mono">${escapeHtml(s.filename)}</td>
          <td><span class="pill pill-info">${escapeHtml(s.vendor)}</span></td>
          <td>${new Date(s.imported_at).toLocaleString()}</td>
          <td class="num">${sum.security_rules ?? "—"}</td>
          <td class="num">${sum.addresses ?? "—"}</td>
          <td class="num">${sum.services ?? "—"}</td>
        </tr>`;
      })
      .join("");
  }

  function addrValue(a) {
    const v = a.value || {};
    if (v.kind === "ip_netmask") return v.value || "";
    if (v.kind === "ip_range") return `${v.from || ""}-${v.to || ""}`;
    if (v.kind === "fqdn") return v.value || "";
    if (v.kind === "ip_wildcard") return `${v.ip || ""}/${v.mask || ""}`;
    if (v.kind === "country") return v.code || "";
    if (v.kind === "mac") return v.value || "";
    if (v.kind === "dynamic") return v.sub_type || "";
    return JSON.stringify(v);
  }

  function setAddrValue(a, kind, raw) {
    if (kind === "ip_netmask") a.value = { kind: "ip_netmask", value: raw };
    else if (kind === "fqdn") a.value = { kind: "fqdn", value: raw };
    else if (kind === "country") a.value = { kind: "country", code: raw };
    else if (kind === "mac") a.value = { kind: "mac", value: raw };
    else if (kind === "dynamic") a.value = { kind: "dynamic", sub_type: raw };
    else if (kind === "ip_wildcard") {
      const [ip, mask] = raw.split("/");
      a.value = { kind: "ip_wildcard", ip: (ip || "").trim(), mask: (mask || "255.255.255.255").trim() };
    } else if (kind === "ip_range") {
      const [from, to] = raw.split("-");
      a.value = { kind: "ip_range", from: (from || "").trim(), to: (to || "").trim() };
    } else {
      a.value = { kind: "ip_netmask", value: raw };
    }
  }

  function renderAddresses() {
    const body = $("addresses-body");
    const all = state.project.document.addresses || [];
    const q = state.filters.addr.toLowerCase();
    const filtered = all
      .map((a, i) => ({ a, i }))
      .filter(({ a }) => !q || (a.name || "").toLowerCase().includes(q) || addrValue(a).toLowerCase().includes(q));
    renderPager("addr-pager", filtered.length, "addr", renderAddresses);
    const start = state.pages.addr * PAGE_SIZE;
    const pageRows = filtered.slice(start, start + PAGE_SIZE);

    body.innerHTML = pageRows
      .map(({ a, i }) => {
        const kind = (a.value && a.value.kind) || "ip_netmask";
        const meta = [
          a.associated_interface ? `if:${a.associated_interface}` : null,
          ...(a.tags || []),
        ].filter(Boolean);
        return `<tr>
          <td class="mono">${escapeHtml(a.name)}</td>
          <td><span class="pill pill-neutral">${escapeHtml(kind)}</span></td>
          <td class="mono">${escapeHtml(addrValue(a))}</td>
          <td>${meta.length ? renderChips(meta, 3) : '<span style="color:var(--text-muted)">—</span>'}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-secondary btn-sm" type="button" data-edit-addr="${i}">Edit</button>
              <button class="btn btn-ghost btn-sm" type="button" data-del-addr="${i}">Delete</button>
            </div>
          </td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="5" class="empty-cell">No matching addresses</td></tr>';

    body.querySelectorAll("[data-edit-addr]").forEach((btn) => {
      btn.addEventListener("click", () => openAddressDrawer(+btn.dataset.editAddr));
    });
    body.querySelectorAll("[data-del-addr]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.project.document.addresses.splice(+btn.dataset.delAddr, 1);
        markDirty();
        renderAddresses();
      });
    });
  }

  function openAddressDrawer(index) {
    const isNew = index === null;
    const a = isNew
      ? { name: `addr_${(state.project.document.addresses || []).length + 1}`, value: { kind: "ip_netmask", value: "10.0.0.0/24" }, tags: [] }
      : state.project.document.addresses[index];
    const kind = (a.value && a.value.kind) || "ip_netmask";
    const opts = ["ip_netmask", "ip_range", "fqdn", "ip_wildcard", "country", "mac", "dynamic"];
    openDrawer(
      isNew ? "Add Address Object" : `Edit Address: ${a.name}`,
      `
        <div class="field"><label>Name</label><input id="ed-addr-name" type="text" value="${escapeAttr(a.name)}" /></div>
        <div class="field"><label>Type</label>
          <select id="ed-addr-kind">${opts.map((k) => `<option value="${k}" ${kind === k ? "selected" : ""}>${k}</option>`).join("")}</select>
        </div>
        <div class="field"><label>Value</label><input id="ed-addr-val" type="text" value="${escapeAttr(addrValue(a))}" /></div>
        <div class="field"><label>Description</label><input id="ed-addr-desc" type="text" value="${escapeAttr(a.description || "")}" /></div>
      `,
      `<button id="ed-cancel" class="btn btn-secondary" type="button">Cancel</button>
       <button id="ed-save" class="btn btn-primary" type="button">Apply</button>`
    );
    $("ed-cancel").addEventListener("click", closeDrawer);
    $("ed-save").addEventListener("click", () => {
      const name = $("ed-addr-name").value.trim();
      const val = $("ed-addr-val").value.trim();
      const k = $("ed-addr-kind").value;
      const desc = $("ed-addr-desc").value.trim();
      if (!name) return toast("Name is required", true);
      a.name = name;
      setAddrValue(a, k, val);
      if (desc) a.description = desc; else delete a.description;
      if (isNew) {
        state.project.document.addresses = state.project.document.addresses || [];
        state.project.document.addresses.unshift(a);
      }
      markDirty();
      closeDrawer();
      renderAddresses();
    });
  }

  function svcValue(s) {
    const v = s.value || {};
    if (v.kind === "tcp" || v.kind === "udp") return v.port || "";
    if (v.kind === "tcp_udp") return v.udp_port ? `tcp:${v.port} / udp:${v.udp_port}` : (v.port || "");
    if (v.kind === "protocol") return `proto ${v.protocol ?? ""}`;
    if (v.kind === "icmp") return v.icmp_type != null ? `type ${v.icmp_type}` : "icmp";
    if (v.kind === "any") return "any";
    return "";
  }

  function setSvcValue(s, kind, raw) {
    if (kind === "tcp") s.value = { kind: "tcp", port: raw };
    else if (kind === "udp") s.value = { kind: "udp", port: raw };
    else if (kind === "tcp_udp") s.value = { kind: "tcp_udp", port: raw };
    else if (kind === "icmp") s.value = { kind: "icmp" };
    else s.value = { kind: "any" };
  }

  function renderServices() {
    const body = $("services-body");
    const all = state.project.document.services || [];
    const q = state.filters.svc.toLowerCase();
    const filtered = all
      .map((s, i) => ({ s, i }))
      .filter(({ s }) => !q || (s.name || "").toLowerCase().includes(q) || svcValue(s).toLowerCase().includes(q));
    renderPager("svc-pager", filtered.length, "svc", renderServices);
    const start = state.pages.svc * PAGE_SIZE;
    const pageRows = filtered.slice(start, start + PAGE_SIZE);

    body.innerHTML = pageRows
      .map(({ s, i }) => {
        const v = s.value || {};
        const kind = v.kind || "tcp";
        return `<tr>
          <td class="mono">${escapeHtml(s.name)}</td>
          <td><span class="pill pill-neutral">${escapeHtml(kind)}</span></td>
          <td class="mono">${escapeHtml(svcValue(s))}</td>
          <td class="mono">${escapeHtml(v.source_port || "—")}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-secondary btn-sm" type="button" data-edit-svc="${i}">Edit</button>
              <button class="btn btn-ghost btn-sm" type="button" data-del-svc="${i}">Delete</button>
            </div>
          </td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="5" class="empty-cell">No matching services</td></tr>';

    body.querySelectorAll("[data-edit-svc]").forEach((btn) => {
      btn.addEventListener("click", () => openServiceDrawer(+btn.dataset.editSvc));
    });
    body.querySelectorAll("[data-del-svc]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.project.document.services.splice(+btn.dataset.delSvc, 1);
        markDirty();
        renderServices();
      });
    });
  }

  function openServiceDrawer(index) {
    const isNew = index === null;
    const s = isNew
      ? { name: `svc_${(state.project.document.services || []).length + 1}`, value: { kind: "tcp", port: "443" } }
      : state.project.document.services[index];
    const kind = (s.value && s.value.kind) || "tcp";
    const opts = ["tcp", "udp", "tcp_udp", "icmp", "any"];
    openDrawer(
      isNew ? "Add Service Object" : `Edit Service: ${s.name}`,
      `
        <div class="field"><label>Name</label><input id="ed-svc-name" type="text" value="${escapeAttr(s.name)}" /></div>
        <div class="field"><label>Protocol</label>
          <select id="ed-svc-kind">${opts.map((k) => `<option value="${k}" ${kind === k ? "selected" : ""}>${k}</option>`).join("")}</select>
        </div>
        <div class="field"><label>Port / Range</label><input id="ed-svc-val" type="text" value="${escapeAttr(svcValue(s))}" /></div>
      `,
      `<button id="ed-cancel" class="btn btn-secondary" type="button">Cancel</button>
       <button id="ed-save" class="btn btn-primary" type="button">Apply</button>`
    );
    $("ed-cancel").addEventListener("click", closeDrawer);
    $("ed-save").addEventListener("click", () => {
      const name = $("ed-svc-name").value.trim();
      const val = $("ed-svc-val").value.trim();
      const k = $("ed-svc-kind").value;
      if (!name) return toast("Name is required", true);
      s.name = name;
      setSvcValue(s, k, val);
      if (isNew) {
        state.project.document.services = state.project.document.services || [];
        state.project.document.services.unshift(s);
      }
      markDirty();
      closeDrawer();
      renderServices();
    });
  }

  function listField(arr) { return (arr || []).join(", "); }
  function parseList(s) {
    const out = s.split(",").map((x) => x.trim()).filter(Boolean);
    return out.length ? out : ["any"];
  }

  function actionPill(action) {
    if (action === "allow") return '<span class="pill pill-ok">allow</span>';
    if (action === "deny" || action === "drop") return `<span class="pill pill-danger">${escapeHtml(action)}</span>`;
    return `<span class="pill pill-warn">${escapeHtml(action)}</span>`;
  }

  function renderRules() {
    const body = $("rules-body");
    const all = state.project.document.security_rules || [];
    const q = state.filters.rule.toLowerCase();
    const filtered = all
      .map((r, i) => ({ r, i }))
      .filter(({ r }) => {
        if (!q) return true;
        return [r.name, listField(r.from_zones), listField(r.to_zones), listField(r.source), listField(r.destination), listField(r.service)]
          .some((f) => (f || "").toLowerCase().includes(q));
      });
    renderPager("rule-pager", filtered.length, "rule", renderRules);
    const start = state.pages.rule * PAGE_SIZE;
    const pageRows = filtered.slice(start, start + PAGE_SIZE);

    body.innerHTML = pageRows
      .map(({ r, i }) => {
        const flags = [];
        if (r.disabled) flags.push('<span class="pill pill-neutral">disabled</span>');
        if (r.nat_enabled) flags.push('<span class="pill pill-info">NAT</span>');
        if (r.source_negate || r.destination_negate) flags.push('<span class="pill pill-warn">negate</span>');
        if (r.internet_services && r.internet_services.length) flags.push('<span class="pill pill-info">ISDB</span>');
        return `<tr>
          <td class="mono">${escapeHtml(r.name)}</td>
          <td><span class="mono">${escapeHtml(listField(r.from_zones))}</span> → <span class="mono">${escapeHtml(listField(r.to_zones))}</span></td>
          <td>${renderChips(r.source, 3)}</td>
          <td>${renderChips(r.destination, 3)}</td>
          <td>${renderChips(r.service, 3)}</td>
          <td>${actionPill(r.action)}</td>
          <td>${flags.length ? `<div class="chip-list">${flags.join("")}</div>` : '<span style="color:var(--text-muted)">—</span>'}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-secondary btn-sm" type="button" data-edit-rule="${i}">Edit</button>
              <button class="btn btn-ghost btn-sm" type="button" data-del-rule="${i}">Delete</button>
            </div>
          </td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="8" class="empty-cell">No matching security rules</td></tr>';

    body.querySelectorAll("[data-edit-rule]").forEach((btn) => {
      btn.addEventListener("click", () => openRuleDrawer(+btn.dataset.editRule));
    });
    body.querySelectorAll("[data-del-rule]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.project.document.security_rules.splice(+btn.dataset.delRule, 1);
        markDirty();
        renderRules();
      });
    });
  }

  function openRuleDrawer(index) {
    const isNew = index === null;
    const r = isNew
      ? {
          name: `rule_${(state.project.document.security_rules || []).length + 1}`,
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
          tags: [],
          profiles: {},
        }
      : state.project.document.security_rules[index];
    const actions = ["allow", "deny", "drop", "reset_client", "reset_server", "reset_both"];
    openDrawer(
      isNew ? "Add Security Rule" : `Edit Rule: ${r.name}`,
      `
        <div class="field"><label>Rule Name</label><input id="ed-r-name" type="text" value="${escapeAttr(r.name)}" /></div>
        <div class="field"><label>From Zones (comma-separated)</label><input id="ed-r-from" type="text" value="${escapeAttr(listField(r.from_zones))}" /></div>
        <div class="field"><label>To Zones (comma-separated)</label><input id="ed-r-to" type="text" value="${escapeAttr(listField(r.to_zones))}" /></div>
        <div class="field"><label>Source</label><input id="ed-r-src" type="text" value="${escapeAttr(listField(r.source))}" /></div>
        <div class="field"><label>Destination</label><input id="ed-r-dst" type="text" value="${escapeAttr(listField(r.destination))}" /></div>
        <div class="field"><label>Service</label><input id="ed-r-svc" type="text" value="${escapeAttr(listField(r.service))}" /></div>
        <div class="field"><label>Action</label>
          <select id="ed-r-act">${actions.map((a) => `<option value="${a}" ${r.action === a ? "selected" : ""}>${a}</option>`).join("")}</select>
        </div>
        <div class="field"><label>Description</label><input id="ed-r-desc" type="text" value="${escapeAttr(r.description || "")}" /></div>
        <label class="checkbox-label"><input id="ed-r-dis" type="checkbox" ${r.disabled ? "checked" : ""} /><span>Rule disabled</span></label>
      `,
      `<button id="ed-cancel" class="btn btn-secondary" type="button">Cancel</button>
       <button id="ed-save" class="btn btn-primary" type="button">Apply</button>`
    );
    $("ed-cancel").addEventListener("click", closeDrawer);
    $("ed-save").addEventListener("click", () => {
      const name = $("ed-r-name").value.trim();
      if (!name) return toast("Rule name is required", true);
      r.name = name;
      r.from_zones = parseList($("ed-r-from").value);
      r.to_zones = parseList($("ed-r-to").value);
      r.source = parseList($("ed-r-src").value);
      r.destination = parseList($("ed-r-dst").value);
      r.service = parseList($("ed-r-svc").value);
      r.action = $("ed-r-act").value;
      r.disabled = $("ed-r-dis").checked;
      const desc = $("ed-r-desc").value.trim();
      if (desc) r.description = desc; else delete r.description;
      if (isNew) {
        state.project.document.security_rules = state.project.document.security_rules || [];
        state.project.document.security_rules.unshift(r);
      }
      markDirty();
      closeDrawer();
      renderRules();
    });
  }

  function renderNat() {
    const body = $("nat-body");
    const all = state.project.document.nat_rules || [];
    const q = state.filters.nat.toLowerCase();
    const filtered = all.filter((n) => !q || (n.name || "").toLowerCase().includes(q) || listField(n.destination).toLowerCase().includes(q));
    renderPager("nat-pager", filtered.length, "nat", renderNat);
    const start = state.pages.nat * PAGE_SIZE;
    const pageRows = filtered.slice(start, start + PAGE_SIZE);

    body.innerHTML = pageRows
      .map((n) => {
        const trans = [
          n.translated_source ? `src→${n.translated_source}` : null,
          n.source_translation_interface ? `if→${n.source_translation_interface}` : null,
          n.translated_destination ? `dst→${n.translated_destination}${n.translated_port ? ":" + n.translated_port : ""}` : null,
        ].filter(Boolean);
        return `<tr>
          <td class="mono">${escapeHtml(n.name)}</td>
          <td><span class="pill pill-info">${escapeHtml(n.nat_type)}</span></td>
          <td><span class="mono">${escapeHtml(listField(n.from_zones))}</span> → <span class="mono">${escapeHtml(listField(n.to_zones))}</span></td>
          <td>${renderChips([...(n.source || []), ...(n.destination || [])], 3)}</td>
          <td>${renderChips(n.service, 2)}</td>
          <td class="mono">${escapeHtml(trans.join(" | ") || "—")}</td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="6" class="empty-cell">No NAT rules</td></tr>';
  }

  function renderNetwork() {
    const doc = state.project.document;
    const ifaces = doc.interfaces || [];
    $("ifaces-body").innerHTML = ifaces
      .map((i) => `<tr>
        <td class="mono">${escapeHtml(i.name)}</td>
        <td class="mono">${escapeHtml(i.ip || "—")}</td>
        <td class="mono">${i.vlan_id ?? "—"}</td>
        <td>${escapeHtml(i.zone || i.role || "—")}</td>
      </tr>`)
      .join("") || '<tr><td colspan="4" class="empty-cell">No interfaces parsed</td></tr>';

    const zones = doc.zones || [];
    $("zones-body").innerHTML = zones
      .map((z) => `<tr>
        <td class="mono">${escapeHtml(z.name)}</td>
        <td>${renderChips(z.interfaces, 6)}</td>
      </tr>`)
      .join("") || '<tr><td colspan="2" class="empty-cell">No zones parsed</td></tr>';

    const routes = doc.static_routes || [];
    $("routes-body").innerHTML = routes
      .map((rt) => `<tr>
        <td class="mono">${escapeHtml(rt.destination)}</td>
        <td class="mono">${escapeHtml(rt.gateway || "—")}</td>
        <td class="mono">${escapeHtml(rt.interface || "—")}</td>
        <td class="num mono">${rt.distance ?? "—"}</td>
      </tr>`)
      .join("") || '<tr><td colspan="4" class="empty-cell">No static routes parsed</td></tr>';

    const vpnRows = [
      ...(doc.ike_gateways || []).map((g) => ({ kind: "IKE", name: g.name, peer: g.peer_ip, detail: g.ike_version })),
      ...(doc.ipsec_tunnels || []).map((t) => ({ kind: "IPsec", name: t.name, peer: t.ike_gateway, detail: `${(t.proxy_ids || []).length} proxy IDs` })),
    ];
    $("vpn-body").innerHTML = vpnRows
      .map((v) => `<tr>
        <td><span class="pill pill-neutral">${v.kind}</span></td>
        <td class="mono">${escapeHtml(v.name)}</td>
        <td class="mono">${escapeHtml(v.peer)}</td>
        <td>${escapeHtml(v.detail)}</td>
      </tr>`)
      .join("") || '<tr><td colspan="4" class="empty-cell">No VPN tunnels parsed</td></tr>';
  }

  function renderExportAndAudit() {
    const issues = (state.project.validation && state.project.validation.issues) || [];
    const errCount = issues.filter((i) => i.severity === "error").length;
    const warnCount = issues.filter((i) => i.severity === "warning").length;
    const infoCount = issues.filter((i) => i.severity === "info").length;

    $("validation-summary").innerHTML = `
      <span class="pill ${errCount ? "pill-danger" : "pill-ok"}">${errCount} Errors</span>
      <span class="pill ${warnCount ? "pill-warn" : "pill-neutral"}">${warnCount} Warnings</span>
      <span class="pill pill-neutral">${infoCount} Info</span>
    `;

    renderValidationTable();

    const a = state.project.analysis || {};
    const boxes = [
      { title: "Unused Addresses", items: a.unused_addresses || [] },
      { title: "Unused Services", items: a.unused_services || [] },
      { title: "Shadowed Rules", items: (a.shadowed_rules || []).map((h) => `${h.earlier} → ${h.later}`) },
      { title: "Broad Allows", items: a.broad_allows || [] },
      { title: "Duplicate Rules", items: (a.duplicate_rules || []).map(([x, y]) => `${x} ≡ ${y}`) },
    ];
    $("analysis-cards").innerHTML = boxes
      .map((b) => `
        <div class="analysis-box">
          <h3>${escapeHtml(b.title)}</h3>
          <div class="big-num">${b.items.length.toLocaleString()}</div>
          ${
            b.items.length
              ? `<ul>${b.items.slice(0, 20).map((x) => `<li class="mono">${escapeHtml(x)}</li>`).join("")}${b.items.length > 20 ? `<li>…and ${b.items.length - 20} more</li>` : ""}</ul>`
              : '<div class="meta-line">None detected</div>'
          }
        </div>
      `)
      .join("");

    $("analysis-out").textContent = state.project.report_markdown || JSON.stringify(a, null, 2);
  }

  function renderValidationTable() {
    const all = (state.project.validation && state.project.validation.issues) || [];
    const sev = state.filters.val;
    const filtered = sev === "all" ? all : all.filter((i) => i.severity === sev);
    renderPager("val-pager", filtered.length, "val", renderValidationTable);
    const start = state.pages.val * PAGE_SIZE;
    const pageRows = filtered.slice(start, start + PAGE_SIZE);

    $("validation-body").innerHTML = pageRows
      .map((i) => {
        const cls = i.severity === "error" ? "pill-danger" : i.severity === "warning" ? "pill-warn" : "pill-neutral";
        return `<tr>
          <td><span class="pill ${cls}">${escapeHtml(i.severity)}</span></td>
          <td class="mono">${escapeHtml(i.code)}</td>
          <td class="mono">${escapeHtml(i.object || "—")}</td>
          <td>${escapeHtml(i.message)}</td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="4" class="empty-cell">No validation issues</td></tr>';
  }

  // Dropzone & File Selection
  const dropzone = $("dropzone");
  const fileInput = $("import-file");

  function setSelectedFile(file) {
    state.selectedFile = file || null;
    if (file) {
      $("dropzone-label").textContent = file.name;
      $("selected-file-meta").textContent = `${(file.size / 1024).toFixed(1)} KB ready to import`;
      $("btn-import").disabled = false;
    } else {
      $("dropzone-label").textContent = "Drop a firewall config or backup file here, or click to browse";
      $("selected-file-meta").textContent = "No file selected";
      $("btn-import").disabled = true;
    }
  }

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
  });
  fileInput.addEventListener("change", () => setSelectedFile(fileInput.files[0]));
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag-over"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  });

  // Search / filters / tabs
  $("addr-search").addEventListener("input", (e) => { state.filters.addr = e.target.value; state.pages.addr = 0; renderAddresses(); });
  $("svc-search").addEventListener("input", (e) => { state.filters.svc = e.target.value; state.pages.svc = 0; renderServices(); });
  $("rule-search").addEventListener("input", (e) => { state.filters.rule = e.target.value; state.pages.rule = 0; renderRules(); });
  $("nat-search").addEventListener("input", (e) => { state.filters.nat = e.target.value; state.pages.nat = 0; renderNat(); });
  $("val-filter").addEventListener("change", (e) => { state.filters.val = e.target.value; state.pages.val = 0; renderValidationTable(); });

  $("btn-toggle-md").addEventListener("click", () => {
    const wrap = $("analysis-md-wrap");
    const hidden = wrap.classList.toggle("hidden");
    $("btn-toggle-md").textContent = hidden ? "View Markdown Report" : "Hide Markdown Report";
  });

  document.querySelectorAll(".tab-bar button").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.dataset.tab;
      document.querySelectorAll(".tab-bar button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${name}`));
    });
  });

  // Preview export output in drawer
  document.querySelectorAll("[data-preview]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!state.currentId) return;
      const fmt = btn.dataset.preview;
      try {
        const res = await fetch(`/api/workspace/projects/${state.currentId}/export/${fmt}`);
        const text = await res.text();
        const capped = text.length > 200000 ? text.slice(0, 200000) + "\n\n…(truncated preview; use Download for full file)" : text;
        openDrawer(
          `Preview: ${fmt.toUpperCase()}`,
          `<pre class="code-pre">${escapeHtml(capped)}</pre>`,
          `<button id="prev-copy" class="btn btn-secondary" type="button">Copy</button>
           <button id="prev-close" class="btn btn-primary" type="button">Close</button>`
        );
        $("prev-close").addEventListener("click", closeDrawer);
        $("prev-copy").addEventListener("click", async () => {
          await navigator.clipboard.writeText(text);
          toast("Copied to clipboard");
        });
      } catch (e) {
        toast(e.message, true);
      }
    });
  });

  // Actions
  $("create-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("new-project-name").value.trim();
    if (!name) return toast("Enter a project name", true);
    try {
      const p = await api("/api/workspace/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name }),
      });
      $("new-project-name").value = "";
      state.currentId = p.id;
      state.project = p;
      markDirty(false);
      await refreshList();
      renderWorkspace();
      toast(`Created project "${p.name}"`);
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("btn-rename").addEventListener("click", async () => {
    if (!state.project) return;
    const next = prompt("Rename project:", state.project.name);
    if (!next || !next.trim() || next.trim() === state.project.name) return;
    try {
      const p = await api(`/api/workspace/projects/${state.currentId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: next.trim() }),
      });
      state.project = p;
      await refreshList();
      renderWorkspace();
      toast("Project renamed");
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("btn-import").addEventListener("click", async () => {
    if (!state.currentId) return toast("Open or create a project first", true);
    const file = state.selectedFile;
    if (!file) return toast("Choose a config file", true);
    const fd = new FormData();
    fd.append("file", file);
    fd.append("vendor", $("import-vendor").value || "auto");
    fd.append("filename", file.name);
    const zm = $("import-zone-map").value.trim();
    if (zm) fd.append("zone_map", zm);
    if ($("import-dedup").checked) fd.append("dedup", "true");
    try {
      $("btn-import").disabled = true;
      $("btn-import").textContent = "Importing…";
      const res = await api(`/api/workspace/projects/${state.currentId}/import`, {
        method: "POST",
        body: fd,
      });
      state.project = res.project;
      markDirty(false);
      setSelectedFile(null);
      fileInput.value = "";
      await refreshList();
      renderWorkspace();
      toast(`Imported ${res.source.filename} (${res.source.vendor})`);
    } catch (e) {
      toast(e.message, true);
    } finally {
      $("btn-import").textContent = "Import & Merge";
      $("btn-import").disabled = !state.selectedFile;
    }
  });

  $("btn-save").addEventListener("click", async () => {
    if (!state.project) return;
    try {
      const p = await api(`/api/workspace/projects/${state.currentId}/document`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ document: state.project.document }),
      });
      state.project = p;
      markDirty(false);
      await refreshList();
      renderWorkspace();
      toast("Saved changes");
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("btn-dedup").addEventListener("click", async () => {
    if (!state.currentId) return;
    if (state.dirty && !confirm("Save edits first? Dedup operates on the last saved document. Continue?")) return;
    try {
      const p = await api(`/api/workspace/projects/${state.currentId}/dedup`, { method: "POST" });
      state.project = p;
      markDirty(false);
      await refreshList();
      renderWorkspace();
      toast("Deduplication complete");
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("btn-delete").addEventListener("click", async () => {
    if (!state.currentId) return;
    if (!confirm("Delete this project permanently?")) return;
    try {
      await api(`/api/workspace/projects/${state.currentId}`, { method: "DELETE" });
      state.currentId = null;
      state.project = null;
      markDirty(false);
      await refreshList();
      renderWorkspace();
      toast("Project deleted");
    } catch (e) {
      toast(e.message, true);
    }
  });

  $("btn-add-address").addEventListener("click", () => openAddressDrawer(null));
  $("btn-add-service").addEventListener("click", () => openServiceDrawer(null));
  $("btn-add-rule").addEventListener("click", () => openRuleDrawer(null));

  refreshList().catch((e) => toast(e.message, true));
})();
