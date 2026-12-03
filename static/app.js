(() => {
  "use strict";

  // =====================================================================
  // helpers
  // =====================================================================

  const CSRF = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = n => Number(n || 0).toLocaleString();
  const pageEl = $("#page");

  const tTime = ts => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const tFull = ts => new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });
  const tShort = ts => {
    const d = new Date(ts * 1000), now = new Date();
    return d.toDateString() === now.toDateString()
      ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
      : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  };
  function ago(ts) {
    if (!ts) return "never";
    const s = Math.round(Date.now() / 1000 - ts);
    if (s < 0) return "in " + dur(-s);
    if (s < 10) return "just now";
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }
  function dur(s) {
    s = Math.round(s);
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.round(s / 60)} min`;
    if (s < 86400) return `${+(s / 3600).toFixed(1)} h`;
    return `${+(s / 86400).toFixed(1)} days`;
  }
  const timeCell = ts => `<time datetime="${new Date(ts * 1000).toISOString()}" title="${esc(tFull(ts))}" data-ago="${ts}">${ago(ts)}</time>`;

  async function api(path, { method = "GET", body } = {}) {
    const opts = { method, headers: { Accept: "application/json" } };
    if (method !== "GET") opts.headers["X-CSRF-Token"] = CSRF;
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch {
      throw new Error("Can't reach the mini-siem server. Is it still running?");
    }
    if (res.status === 401) { location.href = "/login"; throw new Error("Signed out"); }
    let data = {};
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  const ICON = {
    x: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="m4 4 8 8M12 4l-8 8" stroke-linecap="round"/></svg>',
    check: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="m3 8.5 3 3 7-7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    alert: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.5"/><path d="M8 4.5v4M8 11v.5" stroke-linecap="round"/></svg>',
    copy: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><rect x="5" y="5" width="8.5" height="8.5" rx="1.5"/><path d="M3 10.5V3.5A1 1 0 0 1 4 2.5h6.5"/></svg>',
    refresh: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    download: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M8 2.5v8M4.5 7 8 10.5 11.5 7M3 13.5h10" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    ban: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.5"/><path d="m4.2 4.2 7.6 7.6"/></svg>',
  };
  const SEV_ICON = {
    critical: '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M5.3 1.5h5.4l3.8 3.8v5.4l-3.8 3.8H5.3l-3.8-3.8V5.3z"/></svg>',
    high:     '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 1.5 15 14H1z"/></svg>',
    medium:   '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 1.5 14.5 8 8 14.5 1.5 8z"/></svg>',
    low:      '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><circle cx="8" cy="8" r="5.5"/></svg>',
    info:     '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5"/></svg>',
  };
  const cap = s => s ? s[0].toUpperCase() + s.slice(1) : "";
  const sev = s => `<span class="sev sev-${esc(s)}">${SEV_ICON[s] || SEV_ICON.info}${esc(cap(s))}</span>`;
  const STATUS_LABEL = { open: "Open", acknowledged: "Acknowledged", resolved: "Resolved" };
  const status = s => `<span class="status status-${esc(s)}"><span class="dot"></span>${esc(STATUS_LABEL[s] || s)}</span>`;
  const ipLink = ip => ip ? `<button type="button" class="link mono" data-ip="${esc(ip)}">${esc(ip)}</button>` : '<span class="faint">—</span>';

  const CAT_COLOR = { network: "var(--s-network)", auth: "var(--s-authfail)", web: "var(--s-other)",
    privilege: "var(--s-authok)", account: "var(--s-other)" };
  const catTag = ev => {
    const color = ev.category === "auth" && ev.outcome === "success" ? "var(--s-authok)"
      : CAT_COLOR[ev.category] || "var(--ink-3)";
    return `<span class="tag"><i class="sw" style="background:${color}"></i>${esc(ev.category)}${ev.action ? ` · ${esc(ev.action.replace(/_/g, " "))}` : ""}</span>`;
  };
  const outcomeTag = o => o === "failure" ? '<span class="pill bad">failure</span>'
    : o === "success" ? '<span class="pill ok">success</span>' : "";

  const SOURCE_LABEL = { journal: "Journal", syslog: "Syslog", sensors: "Decoy sensor", sensor: "Decoy sensor",
    netmon: "Socket monitor", files: "Log file", ingest: "Ingest API", console: "Console" };

  // ---------- toasts ----------
  function toast(title, text = "", kind = "ok", ms = 5000) {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.setAttribute("role", kind === "error" ? "alert" : "status");
    el.innerHTML = `${kind === "error" ? ICON.alert : kind === "alert" ? SEV_ICON.high : ICON.check}
      <div class="t-body"><div class="t-title">${esc(title)}</div>${text ? `<div class="t-text">${text}</div>` : ""}</div>
      <button class="x" type="button" aria-label="Dismiss">×</button>`;
    el.querySelector(".x").onclick = () => el.remove();
    $("#toasts").appendChild(el);
    if (ms) setTimeout(() => el.remove(), ms);
    return el;
  }
  const fail = e => toast("Something went wrong", esc(e.message), "error", 8000);

  async function copy(text, label = "Copied") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      toast("Couldn't copy", "Your browser blocked clipboard access. Select the text and copy it manually.", "error");
    }
  }

  // ---------- drawer ----------
  const drawerRoot = $("#drawer-root");
  let drawerCtx = null;
  function openDrawer(ctx) {
    drawerCtx = ctx;
    drawerRoot.innerHTML = `<div class="scrim" data-close></div>
      <aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title"><div class="loading">Loading…</div></aside>`;
    drawerRoot.querySelector(".scrim").onclick = closeDrawer;
    ctx.load();
  }
  function setDrawer(html) {
    const d = drawerRoot.querySelector(".drawer");
    if (!d) return null;
    const scroll = d.querySelector(".drawer-body")?.scrollTop || 0;
    d.innerHTML = html;
    const body = d.querySelector(".drawer-body");
    if (body) body.scrollTop = scroll;
    d.querySelector("[data-close]")?.addEventListener("click", closeDrawer);
    return d;
  }
  function closeDrawer() {
    drawerRoot.innerHTML = "";
    drawerCtx = null;
    current?.refresh?.();
  }
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && drawerCtx) closeDrawer();
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      const s = pageEl.querySelector('input[type="search"]');
      if (s) { e.preventDefault(); s.focus(); }
    }
  });
  const drawerHead = (eyebrow, title) => `<div class="drawer-head"><div><div>${eyebrow}</div><h2 id="drawer-title">${title}</h2></div>
    <button class="btn btn-ghost btn-icon close" type="button" data-close aria-label="Close">${ICON.x}</button></div>`;

  // ---------- global delegation ----------
  document.addEventListener("click", e => {
    const ipEl = e.target.closest("[data-ip]");
    if (ipEl) { e.preventDefault(); e.stopPropagation(); openIP(ipEl.dataset.ip); return; }
    const aEl = e.target.closest("[data-alert]");
    if (aEl && !e.target.closest("input,button:not([data-alert]),a")) { e.preventDefault(); openAlert(+aEl.dataset.alert); return; }
    const cEl = e.target.closest("[data-copy]");
    if (cEl) { copy(cEl.dataset.copy, cEl.dataset.copyLabel || "Copied"); }
  });

  // relative times stay fresh
  setInterval(() => $$("[data-ago]").forEach(t => { t.textContent = ago(+t.dataset.ago); }), 15000);

  // =====================================================================
  // stacked bar chart (hand-drawn SVG)
  // =====================================================================

  const TL_SERIES = [
    { key: "network",   label: "Network",       color: "var(--s-network)" },
    { key: "auth_fail", label: "Auth failure",  color: "var(--s-authfail)" },
    { key: "auth_ok",   label: "Auth success",  color: "var(--s-authok)" },
    { key: "other",     label: "Other",         color: "var(--s-other)" },
  ];
  let chartHover = null;

  function niceStep(raw) {
    const p = Math.pow(10, Math.floor(Math.log10(raw || 1)));
    const n = raw / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }
  const roundTop = (x, y, w, h, r) =>
    `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;

  function drawStacked(el, rows, bucket) {
    const cols = rows.map(r => {
      const vals = TL_SERIES.map(s => r[s.key] || 0);
      return { t: r.t, vals, total: vals.reduce((a, b) => a + b, 0) };
    });
    const W = Math.max(320, el.clientWidth), H = 220;
    const pad = { t: 8, r: 4, b: 24, l: 36 };
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const maxV = Math.max(4, ...cols.map(c => c.total));
    const step = niceStep(maxV / 4);
    const yMax = Math.ceil(maxV / step) * step;
    const y = v => pad.t + ih - (v / yMax) * ih;
    const slot = iw / cols.length;
    const bw = Math.max(3, Math.min(18, slot * 0.64));
    const GAP = 2;
    const label = t => {
      const d = new Date(t * 1000);
      return bucket >= 3600 ? d.toLocaleDateString([], { weekday: "short" }) + " " + d.toLocaleTimeString([], { hour: "2-digit" })
        : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    };
    const every = Math.ceil(cols.length / Math.max(2, Math.floor(iw / 90)));

    let svg = `<svg viewBox="0 0 ${W} ${H}" height="${H}" aria-hidden="true">`;
    for (let v = 0; v <= yMax; v += step) {
      const yy = Math.round(y(v)) + 0.5;
      svg += `<line class="${v === 0 ? "baseline" : "gridline"}" x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}"/>`;
      svg += `<text class="tick" x="${pad.l - 8}" y="${yy + 4}" text-anchor="end">${fmt(v)}</text>`;
    }
    cols.forEach((c, i) => {
      const x = pad.l + i * slot + (slot - bw) / 2;
      let base = y(0), segs = "";
      const present = c.vals.map((v, k) => [v, k]).filter(([v]) => v > 0);
      present.forEach(([v, k], j) => {
        const yTop = base - (v / yMax) * ih;
        const bottom = j === 0 ? base : base - GAP;
        const h = Math.max(1, bottom - yTop);
        segs += j === present.length - 1
          ? `<path class="seg" fill="${TL_SERIES[k].color}" d="${roundTop(x, yTop, bw, h, Math.min(4, bw / 2, h))}"/>`
          : `<rect class="seg" fill="${TL_SERIES[k].color}" x="${x}" y="${yTop}" width="${bw}" height="${h}"/>`;
        base = yTop;
      });
      svg += `<g class="col">${segs}</g>`;
      if ((cols.length - 1 - i) % every === 0) {
        svg += `<text class="tick" x="${x + bw / 2}" y="${H - 6}" text-anchor="middle">${i === cols.length - 1 ? "now" : esc(label(c.t))}</text>`;
      }
    });
    svg += `</svg><div class="tooltip" role="presentation"></div>`;
    el.innerHTML = svg;

    const tip = el.querySelector(".tooltip");
    const groups = el.querySelectorAll(".col");
    const show = i => {
      const c = cols[i];
      el.classList.add("has-hover");
      groups.forEach((g, gi) => g.classList.toggle("is-hover", gi === i));
      const end = c.t + bucket;
      tip.innerHTML = `<div class="t-head">${esc(tShort(c.t))} – ${esc(new Date(end * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</div>` +
        TL_SERIES.map((s, k) => `<div class="t-row"><span><i class="sw" style="background:${s.color}"></i>${s.label}</span><span class="num">${fmt(c.vals[k])}</span></div>`).join("") +
        `<div class="t-row t-total"><span>Total</span><span class="num">${fmt(c.total)}</span></div>`;
      const cx = pad.l + i * slot + slot / 2, TW = 200;
      tip.style.left = `${cx + slot / 2 + TW + 8 <= W ? cx + slot / 2 + 8 : cx - slot / 2 - TW - 8}px`;
      tip.style.top = `${pad.t}px`;
      tip.classList.add("show");
    };
    const hide = () => {
      el.classList.remove("has-hover");
      groups.forEach(g => g.classList.remove("is-hover"));
      tip.classList.remove("show");
    };
    el.onmousemove = e => {
      const rect = el.querySelector("svg").getBoundingClientRect();
      const i = Math.floor(((e.clientX - rect.left) * (W / rect.width) - pad.l) / slot);
      if (i < 0 || i >= cols.length) { chartHover = null; hide(); return; }
      if (i !== chartHover) { chartHover = i; show(i); }
    };
    el.onmouseleave = () => { chartHover = null; hide(); };
    if (chartHover !== null && chartHover < cols.length) show(chartHover);
  }

  function ranked(rows, nameFn, valFn, countKey) {
    if (!rows.length) return `<div class="empty">Nothing in this time range yet.</div>`;
    const max = Math.max(...rows.map(r => r[countKey]));
    return `<ul class="ranked">${rows.map(r => `<li>${nameFn(r)}<span class="r-val">${valFn(r)}</span>
      <span class="r-bar" aria-hidden="true"><span style="width:${(100 * r[countKey] / max).toFixed(1)}%"></span></span></li>`).join("")}</ul>`;
  }

  const SERVICES = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "Postgres", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt",
    2222: "SSH-alt (decoy)", 2323: "Telnet-alt (decoy)", 3390: "RDP-alt (decoy)", 5901: "VNC (decoy)",
    8081: "HTTP-alt (decoy)", 9201: "Elastic-alt (decoy)" };

  const THREAT = {
    normal:   ["Normal", "No open alerts.", '<path d="M12 2.8 4 6v5.6c0 4.6 3.3 8.4 8 9.6 4.7-1.2 8-5 8-9.6V6l-8-3.2Z" stroke-linejoin="round"/><path d="m8.5 12 2.5 2.5 4.5-5" stroke-linecap="round" stroke-linejoin="round"/>'],
    guarded:  ["Guarded", "Only low-severity alerts are open.", '<path d="M12 2.8 4 6v5.6c0 4.6 3.3 8.4 8 9.6 4.7-1.2 8-5 8-9.6V6l-8-3.2Z" stroke-linejoin="round"/><path d="M12 8v4.5M12 15.5v.5" stroke-linecap="round"/>'],
    elevated: ["Elevated", "Medium-severity alerts are waiting for review.", '<path d="M12 3 2.5 20h19L12 3Z" stroke-linejoin="round"/><path d="M12 9.5v4.5M12 17v.5" stroke-linecap="round"/>'],
    high:     ["High", "High-severity alerts are open. Review them and confirm the response.", '<path d="M12 3 2.5 20h19L12 3Z" stroke-linejoin="round"/><path d="M12 9.5v4.5M12 17v.5" stroke-linecap="round"/>'],
    critical: ["Critical", "A critical alert is open — for example a login that followed repeated failures.", '<path d="M8 2.5h8L21.5 8v8L16 21.5H8L2.5 16V8L8 2.5Z" stroke-linejoin="round"/><path d="M12 7.5v5.5M12 16v.5" stroke-linecap="round"/>'],
  };

  const stateDot = s => `<span class="dot ${s === "running" ? "ok" : s === "error" ? "bad" : s === "degraded" ? "warn" : ""}"></span>`;
  const STATE_LABEL = { running: "Running", error: "Error", degraded: "Degraded", disabled: "Disabled", stopped: "Stopped", starting: "Starting" };

  // =====================================================================
  // pages
  // =====================================================================

  const pages = {};
  let current = null;

  // ---------- overview ----------
  pages.overview = {
    title: "Overview",
    range: localStorage.getItem("siem.range") || "24h",
    data: null,
    async mount() {
      pageEl.innerHTML = `<div class="page-head"><h1>Overview</h1><span class="sub" id="ov-sub"></span>
        <div class="actions"><div class="seg" role="group" aria-label="Time range" id="ov-range">
        ${["1h", "24h", "7d"].map(r => `<button type="button" data-r="${r}" aria-pressed="${r === this.range}">${r === "1h" ? "1 hour" : r === "24h" ? "24 hours" : "7 days"}</button>`).join("")}
        </div></div></div><div id="ov-body"><div class="loading">Loading…</div></div>`;
      $("#ov-range").onclick = e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.range = b.dataset.r;
        localStorage.setItem("siem.range", this.range);
        $$("#ov-range button").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
        chartHover = null;
        this.refresh();
      };
      await this.refresh();
      this.timer = setInterval(() => this.refresh(), 10000);
    },
    async refresh() {
      try { this.data = await api(`/api/overview?range=${this.range}`); } catch (e) { return fail(e); }
      if (current !== this) return;
      this.render();
    },
    render() {
      const d = this.data, k = d.kpis;
      const [tl, td, ti] = THREAT[d.threat] || THREAT.normal;
      const rangeLabel = { "1h": "last hour", "24h": "last 24 h", "7d": "last 7 days" }[d.range];
      $("#ov-sub").textContent = `Updated ${new Date().toLocaleTimeString()}`;
      const ac = d.alert_counts;
      $("#ov-body").innerHTML = `
      <section class="threat" data-level="${d.threat}">
        <svg class="threat-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">${ti}</svg>
        <div><div class="threat-label">Threat level</div><div class="threat-value">${tl}</div></div>
        <p class="threat-desc">${td}${k.open_alerts ? ` <a href="#/alerts">Review ${fmt(k.open_alerts)} open alert${k.open_alerts === 1 ? "" : "s"}</a>` : ""}</p>
      </section>
      <section class="kpis" aria-label="Key figures">
        <a class="kpi" href="#/events?range=${d.range}"><div class="kpi-label">Events</div><div class="kpi-value">${fmt(k.events)}</div><div class="kpi-sub">${rangeLabel}</div></a>
        <a class="kpi" href="#/events?range=${d.range}&category=auth&outcome=failure"><div class="kpi-label">Auth failures</div><div class="kpi-value">${fmt(k.auth_failures)}</div><div class="kpi-sub">${rangeLabel}</div></a>
        <div class="kpi"><div class="kpi-label">Source IPs</div><div class="kpi-value">${fmt(k.unique_ips)}</div><div class="kpi-sub">distinct, ${rangeLabel}</div></div>
        <a class="kpi" href="#/alerts"><div class="kpi-label">Open alerts</div><div class="kpi-value">${fmt(k.open_alerts)}</div>
          <div class="kpi-sub">${["critical", "high", "medium", "low"].filter(s => ac[s]).map(s => `${ac[s]} ${s}`).join(" · ") || `${fmt(k.alerts_in_range)} raised, ${rangeLabel}`}</div></a>
        <a class="kpi" href="#/blocklist"><div class="kpi-label">Blocked IPs</div><div class="kpi-value">${fmt(k.blocked)}</div><div class="kpi-sub">active blocks</div></a>
        <a class="kpi" href="#/sources"><div class="kpi-label">Data sources</div><div class="kpi-value">${k.sources_ok}/${k.sources_total}</div><div class="kpi-sub">${k.sources_ok === k.sources_total ? "all healthy" : "need attention"}</div></a>
      </section>
      <div class="grid">
        <div class="stack">
          <section class="panel">
            <div class="panel-head"><h2>Activity</h2><span class="meta">events per ${dur(d.bucket)}</span>
              <div class="tools legend">${TL_SERIES.map(s => `<span><i style="background:${s.color}"></i>${s.label}</span>`).join("")}</div></div>
            <div class="panel-body"><div class="chart" id="ov-chart" role="img" aria-label="Stacked bar chart of events over time by type. The Events page lists the same data."></div></div>
          </section>
          <section class="panel">
            <div class="panel-head"><h2>Open alerts</h2><span class="meta">most severe first</span>
              <div class="tools"><a class="btn btn-sm" href="#/alerts">All alerts</a></div></div>
            ${d.alerts.length ? `<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Alert</th><th class="right">Events</th><th>Last seen</th><th>Status</th></tr></thead><tbody>
              ${d.alerts.map(a => `<tr class="clickable" data-alert="${a.id}"><td>${sev(a.severity)}</td>
                <td><div class="truncate" style="max-width:340px">${esc(a.title)}</div><div class="faint" style="font-size:12px">${esc(a.rule_name)}</div></td>
                <td class="right num">${fmt(a.event_count)}</td><td class="muted nowrap">${timeCell(a.last_seen)}</td><td>${status(a.status)}</td></tr>`).join("")}
              </tbody></table></div>` : `<div class="empty"><strong>No open alerts</strong>Detections show up here the moment a rule fires.</div>`}
          </section>
        </div>
        <div class="stack side">
          <section class="panel"><div class="panel-head"><h2>Top source IPs</h2><span class="meta">by events</span></div>
            <div class="panel-body">${ranked(d.top_ips, r => `<span class="r-name">${ipLink(r.ip)}${r.blocked ? '<span class="pill bad">Blocked</span>' : ""}${r.open_alerts ? `<span class="pill warn">${r.open_alerts} alert${r.open_alerts > 1 ? "s" : ""}</span>` : ""}</span>`,
              r => `${fmt(r.events)}${r.failures ? ` <span class="faint">· ${fmt(r.failures)} failed</span>` : ""}`, "events")}</div></section>
          <section class="panel"><div class="panel-head"><h2>Targeted ports</h2></div>
            <div class="panel-body">${ranked(d.top_ports, r => `<span class="r-name"><a class="link mono" href="#/events?port=${r.port}&range=${d.range}">${r.port}</a><span class="faint" style="font-size:12px">${esc(SERVICES[r.port] || "")}</span></span>`,
              r => `${fmt(r.events)} <span class="faint">· ${fmt(r.sources)} IP${r.sources === 1 ? "" : "s"}</span>`, "events")}</div></section>
          <section class="panel"><div class="panel-head"><h2>Data sources</h2><div class="tools"><a class="btn btn-sm" href="#/sources">Manage</a></div></div>
            <div class="panel-body"><ul class="ranked">${d.sources.map(s => `<li><span class="r-name">${stateDot(s.state)}${esc(s.label)}</span>
              <span class="r-val">${s.events != null ? `${fmt(s.events)} events` : esc(STATE_LABEL[s.state] || s.state)}</span></li>`).join("")}</ul></div></section>
        </div>
      </div>`;
      drawStacked($("#ov-chart"), d.timeline, d.bucket);
    },
    onResize() { if (this.data) drawStacked($("#ov-chart"), this.data.timeline, this.data.bucket); },
  };

  // ---------- alerts ----------
  pages.alerts = {
    title: "Alerts",
    f: { status: "active", severity: "", rule: "", q: "" },
    selected: new Set(),
    data: null,
    async mount(params) {
      if (params.get("entity")) this.f.q = params.get("entity");
      if (params.get("rule")) this.f.rule = params.get("rule");
      pageEl.innerHTML = `<div class="page-head"><h1>Alerts</h1><span class="sub" id="al-sub"></span></div>
        <div class="filters">
          <div class="seg" role="group" aria-label="Status" id="al-status">
            ${[["active", "Active"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"], ["all", "All"]].map(([v, l]) =>
              `<button type="button" data-v="${v}" aria-pressed="${v === this.f.status}">${l}</button>`).join("")}
          </div>
          <select class="select" id="al-sev" aria-label="Severity"><option value="">Any severity</option>
            ${["critical", "high", "medium", "low"].map(s => `<option value="${s}" ${s === this.f.severity ? "selected" : ""}>${cap(s)}</option>`).join("")}</select>
          <select class="select" id="al-rule" aria-label="Rule"><option value="">Any rule</option></select>
          <input class="input" type="search" id="al-q" placeholder="Search title, IP, user, note  ( / )" value="${esc(this.f.q)}">
        </div>
        <div id="al-bulk"></div>
        <section class="panel"><div id="al-table"><div class="loading">Loading…</div></div></section>`;
      $("#al-status").onclick = e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.f.status = b.dataset.v;
        $$("#al-status button").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
        this.selected.clear();
        this.refresh();
      };
      $("#al-sev").onchange = e => { this.f.severity = e.target.value; this.refresh(); };
      $("#al-rule").onchange = e => { this.f.rule = e.target.value; this.refresh(); };
      let t;
      $("#al-q").oninput = e => { clearTimeout(t); t = setTimeout(() => { this.f.q = e.target.value; this.refresh(); }, 250); };
      $("#al-table").addEventListener("change", e => {
        if (e.target.id === "al-all") {
          this.data.alerts.forEach(a => e.target.checked ? this.selected.add(a.id) : this.selected.delete(a.id));
          this.render();
        } else if (e.target.dataset.sel) {
          const id = +e.target.dataset.sel;
          e.target.checked ? this.selected.add(id) : this.selected.delete(id);
          this.renderBulk();
          e.target.closest("tr").classList.toggle("selected", e.target.checked);
        }
      });
      await this.refresh();
      this.timer = setInterval(() => this.refresh(), 15000);
    },
    onPulse(p, prev) { if (prev && p.max_alert_id !== prev.max_alert_id) this.refresh(); },
    async refresh() {
      const q = new URLSearchParams({ status: this.f.status });
      for (const k of ["severity", "rule", "q"]) if (this.f[k]) q.set(k, this.f[k]);
      try { this.data = await api(`/api/alerts?${q}`); } catch (e) { return fail(e); }
      if (current !== this) return;
      const sel = $("#al-rule");
      if (sel.options.length === 1) {
        sel.insertAdjacentHTML("beforeend", this.data.rules.map(r => `<option value="${r.key}" ${r.key === this.f.rule ? "selected" : ""}>${esc(r.name)}</option>`).join(""));
      }
      const t = this.data.totals;
      $("#al-sub").textContent = `${fmt(t.open || 0)} open · ${fmt(t.acknowledged || 0)} acknowledged · ${fmt(t.resolved || 0)} resolved`;
      this.render();
    },
    render() {
      const rows = this.data.alerts;
      const ids = new Set(rows.map(a => a.id));
      [...this.selected].forEach(id => ids.has(id) || this.selected.delete(id));
      const allSel = rows.length && rows.every(a => this.selected.has(a.id));
      $("#al-table").innerHTML = rows.length ? `<div class="table-wrap"><table>
        <thead><tr><th style="width:36px"><input type="checkbox" id="al-all" aria-label="Select all" ${allSel ? "checked" : ""}></th>
        <th>Severity</th><th>Alert</th><th>Entity</th><th class="right">Events</th><th>First seen</th><th>Last seen</th><th>Status</th></tr></thead>
        <tbody>${rows.map(a => `<tr class="clickable ${this.selected.has(a.id) ? "selected" : ""}" data-alert="${a.id}">
          <td><input type="checkbox" data-sel="${a.id}" aria-label="Select alert ${a.id}" ${this.selected.has(a.id) ? "checked" : ""}></td>
          <td>${sev(a.severity)}</td>
          <td><div class="truncate" style="max-width:440px">${esc(a.title)}</div><div class="faint" style="font-size:12px">${esc(a.rule_name)}</div></td>
          <td>${a.entity_type === "ip" ? ipLink(a.entity) : `<span class="mono">${esc(a.entity || "—")}</span>`}</td>
          <td class="right num">${fmt(a.event_count)}</td>
          <td class="muted nowrap">${timeCell(a.first_seen)}</td><td class="muted nowrap">${timeCell(a.last_seen)}</td>
          <td>${status(a.status)}</td></tr>`).join("")}</tbody></table></div>`
        : `<div class="empty"><strong>No alerts match</strong>${this.f.status === "active" ? "Nothing needs attention right now." : "Try a different filter."}</div>`;
      this.renderBulk();
    },
    renderBulk() {
      const n = this.selected.size;
      $("#al-bulk").innerHTML = n ? `<div class="bulkbar"><strong>${n} selected</strong>
        <button class="btn btn-sm" data-bulk="acknowledged">Acknowledge</button>
        <button class="btn btn-sm" data-bulk="resolved">Resolve</button>
        <button class="btn btn-sm" data-bulk="open">Reopen</button>
        <button class="btn btn-ghost btn-sm" data-bulk="">Clear selection</button></div>` : "";
      $$("#al-bulk [data-bulk]").forEach(b => b.onclick = async () => {
        if (!b.dataset.bulk) { this.selected.clear(); return this.render(); }
        try {
          const r = await api("/api/alerts/bulk", { method: "POST", body: { ids: [...this.selected], status: b.dataset.bulk } });
          toast(`${r.updated} alert${r.updated === 1 ? "" : "s"} ${STATUS_LABEL[b.dataset.bulk].toLowerCase()}`);
          this.selected.clear();
          this.refresh();
          refreshPulse();
        } catch (e) { fail(e); }
      });
    },
  };

  // ---------- events ----------
  pages.events = {
    title: "Events",
    f: {},
    rows: [],
    open: new Set(),
    async mount(params) {
      this.f = { range: "24h" };
      for (const [k, v] of params) this.f[k] = v;
      this.rows = []; this.open = new Set(); this.topId = 0; this.newCount = 0;
      pageEl.innerHTML = `<div class="page-head"><h1>Events</h1><span class="sub" id="ev-sub"></span>
        <div class="actions"><a class="btn" id="ev-export">${ICON.download}Export CSV</a></div></div>
        <div class="filters">
          <input class="input" type="search" id="ev-q" placeholder="Search message, IP, user, host  ( / )" value="${esc(this.f.q || "")}">
          <div class="seg" role="group" aria-label="Time range" id="ev-range">
            ${[["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"], ["", "All"]].map(([v, l]) => `<button type="button" data-v="${v}" aria-pressed="${(this.f.range || "") === v}">${l}</button>`).join("")}
          </div>
          <select class="select" id="ev-source" aria-label="Source"><option value="">Any source</option></select>
          <select class="select" id="ev-category" aria-label="Category"><option value="">Any category</option></select>
          <select class="select" id="ev-outcome" aria-label="Outcome"><option value="">Any outcome</option>
            ${["failure", "success", "info"].map(o => `<option ${this.f.outcome === o ? "selected" : ""}>${o}</option>`).join("")}</select>
          <div class="chips" id="ev-chips"></div>
        </div>
        <div class="newpill" id="ev-new" hidden><button class="btn btn-sm" type="button">Show new events</button></div>
        <section class="panel"><div id="ev-table"><div class="loading">Loading…</div></div>
          <div class="panel-foot" id="ev-foot" hidden><button class="btn btn-sm" id="ev-more">Load older events</button><span class="faint" id="ev-count"></span></div></section>`;
      let t;
      $("#ev-q").oninput = e => { clearTimeout(t); t = setTimeout(() => { this.set("q", e.target.value); }, 300); };
      $("#ev-range").onclick = e => {
        const b = e.target.closest("button");
        if (!b) return;
        $$("#ev-range button").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
        this.set("range", b.dataset.v);
      };
      for (const k of ["source", "category", "outcome"]) $(`#ev-${k}`).onchange = e => this.set(k, e.target.value);
      $("#ev-more").onclick = () => this.load(true);
      $("#ev-new").onclick = () => this.load();
      $("#ev-table").addEventListener("click", e => {
        const tr = e.target.closest("tr[data-ev]");
        if (!tr || e.target.closest("button,a")) return;
        const id = +tr.dataset.ev;
        this.open.has(id) ? this.open.delete(id) : this.open.add(id);
        this.render();
      });
      await this.load();
    },
    query(extra = {}) {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries({ ...this.f, ...extra })) if (v) q.set(k, v);
      return q;
    },
    set(k, v) {
      if (v) this.f[k] = v; else delete this.f[k];
      history.replaceState(null, "", `#/events?${this.query()}`);
      this.load();
    },
    async load(more = false) {
      const extra = more && this.rows.length ? { before: this.rows[this.rows.length - 1].id } : {};
      let d;
      try { d = await api(`/api/events?${this.query(extra)}`); } catch (e) { return fail(e); }
      if (current !== this) return;
      const prevTop = this.topId;
      this.rows = more ? this.rows.concat(d.events) : d.events;
      this.fresh = more || !prevTop ? new Set() : new Set(d.events.filter(e => e.id > prevTop).map(e => e.id));
      this.topId = this.rows[0]?.id || this.topId;
      this.total = d.total; this.hasMore = d.has_more;
      $("#ev-new").hidden = true;
      this.fillFacets(d.facets);
      $("#ev-export").href = `/api/events/export.csv?${this.query()}`;
      this.renderChips();
      this.render();
    },
    fillFacets(f) {
      for (const [k, list] of [["source", f.sources], ["category", f.categories]]) {
        const sel = $(`#ev-${k}`);
        const want = this.f[k] || "";
        sel.innerHTML = `<option value="">Any ${k}</option>` + list.map(v =>
          `<option value="${esc(v)}" ${v === want ? "selected" : ""}>${esc(k === "source" ? (SOURCE_LABEL[v] || v) : v)}</option>`).join("");
      }
    },
    renderChips() {
      const labels = { src_ip: "IP", user: "User", port: "Port", alert_id: "Alert", action: "Action", severity: "Severity" };
      $("#ev-chips").innerHTML = Object.entries(labels).filter(([k]) => this.f[k]).map(([k, l]) =>
        `<span class="chip">${l}: <span class="mono">${esc(this.f[k])}</span><button type="button" data-unset="${k}" aria-label="Remove ${l} filter">${ICON.x}</button></span>`).join("");
      $$("#ev-chips [data-unset]").forEach(b => b.onclick = () => this.set(b.dataset.unset, ""));
    },
    render() {
      $("#ev-sub").textContent = `${fmt(this.total)} matching`;
      $("#ev-foot").hidden = !this.rows.length;
      $("#ev-more").hidden = !this.hasMore;
      $("#ev-count").textContent = `Showing ${fmt(this.rows.length)} of ${fmt(this.total)}`;
      if (!this.rows.length) {
        $("#ev-table").innerHTML = `<div class="empty"><strong>No events match these filters</strong>Widen the time range or clear a filter.</div>`;
        return;
      }
      $("#ev-table").innerHTML = `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Source</th><th>Type</th><th>Message</th>
        <th>Source IP</th><th>User</th><th class="right">Port</th></tr></thead><tbody>
        ${this.rows.map(e => `<tr class="clickable ${this.fresh.has(e.id) ? "is-new" : ""}" data-ev="${e.id}" aria-expanded="${this.open.has(e.id)}">
          <td class="mono muted nowrap" title="${esc(tFull(e.ts))}">${esc(tShort(e.ts))}</td>
          <td class="muted nowrap">${esc(SOURCE_LABEL[e.source] || e.source)}</td>
          <td>${catTag(e)}</td>
          <td class="msg"><span class="truncate">${e.severity !== "info" ? sev(e.severity) + " " : ""}${esc(e.message)}</span></td>
          <td>${ipLink(e.src_ip)}</td>
          <td class="mono">${e.user ? `<a class="link mono" href="#/events?user=${encodeURIComponent(e.user)}">${esc(e.user)}</a>` : '<span class="faint">—</span>'}</td>
          <td class="right mono">${e.dst_port ?? '<span class="faint">—</span>'}</td></tr>
          ${this.open.has(e.id) ? `<tr class="detail-row"><td colspan="7"><dl class="kv">
            <dt>Time</dt><dd>${esc(tFull(e.ts))}</dd>
            <dt>Source / program</dt><dd>${esc(SOURCE_LABEL[e.source] || e.source)}${e.program ? ` · ${esc(e.program)}` : ""}${e.host ? ` · host ${esc(e.host)}` : ""}</dd>
            <dt>Classification</dt><dd>${catTag(e)} ${outcomeTag(e.outcome)} ${sev(e.severity)}</dd>
            ${e.src_ip ? `<dt>Source</dt><dd>${ipLink(e.src_ip)}${e.src_port ? ` port ${e.src_port}` : ""}</dd>` : ""}
            <dt>Message</dt><dd>${esc(e.message)}</dd>
            ${e.raw && e.raw !== e.message ? `<dt>Raw</dt><dd><pre class="raw">${esc(e.raw)}</pre></dd>` : ""}
            <dt>Event ID</dt><dd class="mono">${e.id}</dd></dl></td></tr>` : ""}`).join("")}
        </tbody></table></div>`;
    },
    onPulse(p) {
      if (this.topId && p.max_event_id > this.topId) {
        const btn = $("#ev-new button");
        if (btn) { btn.textContent = "New events arrived — show them"; $("#ev-new").hidden = false; }
      }
    },
  };

  // ---------- network ----------
  pages.network = {
    title: "Network",
    hideLoopback: localStorage.getItem("siem.hideLoopback") !== "0",
    async mount() {
      pageEl.innerHTML = `<div class="page-head"><h1>Network</h1><span class="sub" id="nw-sub"></span>
        <div class="actions"><label class="toggle"><input type="checkbox" id="nw-lo" ${this.hideLoopback ? "checked" : ""}><span class="track"></span>Hide loopback</label></div></div>
        <div id="nw-body"><div class="loading">Loading…</div></div>`;
      $("#nw-lo").onchange = e => {
        this.hideLoopback = e.target.checked;
        localStorage.setItem("siem.hideLoopback", this.hideLoopback ? "1" : "0");
        this.render();
      };
      await this.refresh();
      this.timer = setInterval(() => this.refresh(), 10000);
    },
    async refresh() {
      try { this.d = await api("/api/network"); } catch (e) { return fail(e); }
      if (current === this) this.render();
    },
    render() {
      const d = this.d;
      const lo = ip => ip.startsWith("127.") || ip === "::1";
      const listeners = d.listeners.filter(l => !(this.hideLoopback && l.exposure === "loopback"));
      const conns = d.connections.filter(c => !(this.hideLoopback && lo(c.remote_ip)));
      const exposed = d.listeners.filter(l => l.proto === "tcp" && l.exposure !== "loopback");
      const inbound = d.connections.filter(c => !lo(c.remote_ip) && d.listeners.some(l => l.proto === "tcp" && l.local_port === c.local_port));
      $("#nw-sub").textContent = d.updated ? `Snapshot ${ago(d.updated)}` : "Waiting for first scan";
      const EXPO = { all: '<span class="pill warn">All interfaces</span>', interface: '<span class="pill">One interface</span>', loopback: '<span class="pill">Loopback only</span>' };
      const proc = x => x.process ? `${esc(x.process)} <span class="faint">(${x.pid})</span>` : '<span class="faint" title="Owned by another user (run as root to see it)">other user</span>';
      $("#nw-body").innerHTML = `
      <section class="kpis" style="--kpi-cols:4">
        <div class="kpi"><div class="kpi-label">Exposed TCP services</div><div class="kpi-value">${exposed.length}</div><div class="kpi-sub">listening beyond loopback</div></div>
        <div class="kpi"><div class="kpi-label">Inbound connections</div><div class="kpi-value">${inbound.length}</div><div class="kpi-sub">to local listening ports</div></div>
        <div class="kpi"><div class="kpi-label">Decoy ports</div><div class="kpi-value">${d.sensors?.ports?.length || 0}</div><div class="kpi-sub">${d.sensors?.state === "running" ? "watching for scans" : esc(STATE_LABEL[d.sensors?.state] || "off")}</div></div>
        <div class="kpi"><div class="kpi-label">Firewall enforcement</div><div class="kpi-value" style="font-size:16px;margin-top:8px">${d.firewalld.available ? "Available" : "App-level only"}</div><div class="kpi-sub"><a href="#/blocklist">Blocklist settings</a></div></div>
      </section>
      <div class="grid-2">
        <section class="panel"><div class="panel-head"><h2>Listening sockets</h2><span class="meta">${listeners.length} shown</span></div>
          <div class="table-wrap tall"><table><thead><tr><th>Exposure</th><th>Proto</th><th>Address</th><th class="right">Port</th><th>Process</th></tr></thead><tbody>
          ${listeners.map(l => `<tr><td>${EXPO[l.exposure]}</td><td class="mono">${l.proto}${l.ipv6 ? "6" : ""}</td><td class="mono">${esc(l.local_ip)}</td>
            <td class="right mono">${l.local_port}</td><td class="nowrap">${proc(l)} ${l.role === "decoy" ? '<span class="pill">Decoy</span>' : l.role ? '<span class="pill">mini-siem</span>' : ""}</td></tr>`).join("") ||
            `<tr><td colspan="5" class="empty">No listening sockets.</td></tr>`}
          </tbody></table></div></section>
        <section class="panel"><div class="panel-head"><h2>Connections</h2><span class="meta">${conns.length} shown</span></div>
          <div class="table-wrap tall"><table><thead><tr><th>Remote</th><th>Local</th><th>State</th><th>Process</th></tr></thead><tbody>
          ${conns.map(c => `<tr><td class="nowrap">${lo(c.remote_ip) ? `<span class="mono">${esc(c.remote_ip)}</span>` : ipLink(c.remote_ip)}<span class="faint mono">:${c.remote_port}</span> ${c.blocked ? '<span class="pill bad">Blocked</span>' : ""}</td>
            <td class="mono muted nowrap">${esc(c.local_ip)}:${c.local_port}</td><td class="muted nowrap">${esc(c.state.replace("_", " ").toLowerCase())}</td><td class="nowrap">${proc(c)}</td></tr>`).join("") ||
            `<tr><td colspan="4" class="empty">No connections.</td></tr>`}
          </tbody></table></div></section>
      </div>
      <p class="help">New TCP listeners on non-loopback addresses raise a "New exposed service" alert. Process names are visible only for processes you own unless the app runs as root.</p>`;
    },
  };

  // ---------- blocklist ----------
  pages.blocklist = {
    title: "Blocklist",
    async mount() {
      pageEl.innerHTML = `<div class="page-head"><h1>Blocklist</h1><span class="sub" id="bl-sub"></span></div><div id="bl-body"><div class="loading">Loading…</div></div>`;
      await this.refresh();
      this.timer = setInterval(() => { if (!pageEl.contains(document.activeElement) || document.activeElement === pageEl) this.refresh(); }, 15000);
    },
    async refresh() {
      try { this.d = await api("/api/blocks"); } catch (e) { return fail(e); }
      if (current === this) this.render();
    },
    render() {
      const d = this.d;
      $("#bl-sub").textContent = `${d.blocks.length} active`;
      const fw = d.firewalld;
      const enfText = d.enforcement === "firewalld"
        ? (fw.available ? `<div class="callout ok"><strong>firewalld enforcement is on.</strong> Blocked IPs are rejected by the host firewall (runtime rules, re-applied when mini-siem starts).</div>`
          : `<div class="callout bad"><strong>firewalld enforcement is selected but not working.</strong> ${esc(fw.reason)} Until then, blocks are enforced by mini-siem only.</div>`)
        : `<div class="callout"><strong>App-level enforcement.</strong> Blocked IPs can't sign in to this console and are cut off by the decoy sensors, but other services on this host still accept them. ${fw.available ? "firewalld is available — switch in Settings to block at the firewall." : esc(fw.reason)}</div>`;
      $("#bl-body").innerHTML = `
      <div class="mb">${enfText}</div>
      <div class="grid">
        <section class="panel"><div class="panel-head"><h2>Active blocks</h2></div>
          ${d.blocks.length ? `<div class="table-wrap"><table><thead><tr><th>IP</th><th>Reason</th><th>Blocked by</th><th>When</th><th class="right">Hits since</th><th></th></tr></thead><tbody>
          ${d.blocks.map(b => `<tr><td>${ipLink(b.ip)}</td><td><div style="max-width:230px;line-height:1.35" title="${esc(b.reason)}">${b.alert_id ? `<button class="link" data-alert="${b.alert_id}">${esc(b.reason)}</button>` : esc(b.reason)}</div></td>
            <td class="nowrap"><div>${b.created_by === "auto" ? "Auto-response" : esc(b.created_by)}</div><div style="margin-top:3px">${b.method === "firewalld" ? '<span class="pill ok">firewalld</span>' : '<span class="pill">mini-siem</span>'}${b.error ? ` <span class="pill warn" title="${esc(b.error)}">firewall failed</span>` : ""}</div></td>
            <td class="muted nowrap"><div>${timeCell(b.created)}</div><div class="faint" style="font-size:12px">${b.expires ? `expires <span title="${esc(tFull(b.expires))}">${ago(b.expires)}</span>` : "never expires"}</div></td>
            <td class="right num">${fmt(b.events_since)}</td>
            <td class="right"><button class="btn btn-sm" data-unblock="${esc(b.ip)}">Unblock</button></td></tr>`).join("")}
          </tbody></table></div>` : `<div class="empty"><strong>Nothing is blocked</strong>Auto-response blocks attackers here, or block an IP by hand.</div>`}
        </section>
        <div class="stack">
          <section class="panel"><div class="panel-head"><h2>Block an IP</h2></div>
            <form class="panel-body" id="bl-form" style="display:grid;gap:12px">
              <label class="field"><span>IP address</span><input class="input mono" name="ip" required placeholder="203.0.113.10" autocomplete="off"></label>
              <label class="field"><span>Reason</span><input class="input" name="reason" placeholder="Why this IP is blocked" maxlength="200"></label>
              <label class="field"><span>Duration</span><select class="select" name="duration">
                <option value="3600">1 hour</option><option value="86400" selected>24 hours</option><option value="604800">7 days</option><option value="0">Until unblocked</option></select></label>
              <div><button class="btn btn-primary" type="submit">${ICON.ban}Block</button></div>
            </form></section>
          <section class="panel"><div class="panel-head"><h2>Allowlist</h2><span class="meta">never blocked</span></div>
            <div class="panel-body">
              <label class="field"><span>One IP or CIDR range per line</span>
                <textarea class="textarea mono" id="bl-allow" rows="5" spellcheck="false">${esc(d.allowlist.join("\n"))}</textarea></label>
              <p class="help">Add your own admin workstation and gateway so a mistake can't lock you out. Allowlisted sources still raise alerts.</p>
              <div style="margin-top:10px"><button class="btn" id="bl-allow-save">Save allowlist</button></div>
            </div></section>
        </div>
      </div>`;
      $("#bl-form").onsubmit = async e => {
        e.preventDefault();
        const f = new FormData(e.target);
        try {
          const r = await api("/api/blocks", { method: "POST", body: { ip: f.get("ip"), reason: f.get("reason") || "Manual block", duration: +f.get("duration") } });
          toast("Blocked", esc(r.message));
          this.refresh(); refreshPulse();
        } catch (err) { fail(err); }
      };
      $$("[data-unblock]", pageEl).forEach(b => b.onclick = async () => {
        b.disabled = true;
        try { const r = await api(`/api/blocks/${encodeURIComponent(b.dataset.unblock)}`, { method: "DELETE" }); toast("Unblocked", esc(r.message)); this.refresh(); refreshPulse(); }
        catch (err) { b.disabled = false; fail(err); }
      });
      $("#bl-allow-save").onclick = async () => {
        try {
          await api("/api/settings", { method: "PUT", body: { response: { allowlist: $("#bl-allow").value.split(/\n|,/).map(s => s.trim()).filter(Boolean) } } });
          toast("Allowlist saved");
          this.refresh();
        } catch (err) { fail(err); }
      };
    },
  };

  // ---------- sources ----------
  pages.sources = {
    title: "Data sources",
    async mount() {
      pageEl.innerHTML = `<div class="page-head"><h1>Data sources</h1><span class="sub">Where events come from. Everything here is live.</span>
        <div class="actions"><button class="btn" id="src-refresh">${ICON.refresh}Refresh</button></div></div><div id="src-body"><div class="loading">Loading…</div></div>`;
      $("#src-refresh").onclick = () => this.refresh(true);
      this.dirty = false;
      await this.refresh(true);
      this.timer = setInterval(() => this.refresh(), 8000);
    },
    async refresh(force) {
      if (!force && (this.dirty || pageEl.querySelector("input:focus, textarea:focus, select:focus"))) return;
      try { this.d = await api("/api/sources"); } catch (e) { return fail(e); }
      if (current === this) this.render();
    },
    card(s, extra = "", toggle = true) {
      const cfg = this.d.config[s.key];
      return `<section class="panel" data-src="${s.key}"><div class="panel-head"><h2>${esc(s.label)}</h2>
        <span class="src-state">${stateDot(s.state)}${esc(STATE_LABEL[s.state] || s.state)}</span>
        <div class="tools">${toggle && cfg ? `<label class="toggle" title="Enable or disable"><input type="checkbox" data-enable="${s.key}" ${cfg.enabled ? "checked" : ""}><span class="track"></span><span class="sr-only">Enabled</span></label>` : ""}
        ${["journal", "syslog", "sensors", "netmon", "files"].includes(s.key) ? `<button class="btn btn-sm" data-restart="${s.key}">${ICON.refresh}Restart</button>` : ""}</div></div>
        <div class="panel-body">
          ${s.detail ? `<p class="src-detail">${esc(s.detail)}</p>` : ""}
          ${s.error ? `<div class="callout bad" style="margin-bottom:12px">${esc(s.error)}</div>` : ""}
          ${s.events != null ? `<div class="src-stats"><span><b>${fmt(s.events)}</b> events since start</span><span>Last event <b>${s.last_event ? esc(ago(s.last_event)) : "none yet"}</b></span></div>` : ""}
          ${extra}
        </div></section>`;
    },
    render() {
      const d = this.d, by = Object.fromEntries(d.sources.map(s => [s.key, s]));
      const sy = d.config.syslog, host = d.lan_ip;
      const code = (txt, label = "Copied") => `<div class="codeblock"><pre>${esc(txt)}</pre><button class="btn btn-sm btn-icon" type="button" data-copy="${esc(txt)}" data-copy-label="${esc(label)}" aria-label="Copy">${ICON.copy}</button></div>`;
      const files = d.config.files.length ? d.config.files : [{ path: "", format: "auto" }];
      const fileStatus = Object.fromEntries((by.files?.files || []).map(f => [f.path, f]));
      const tokenMasked = d.ingest_token.slice(0, 6) + "•".repeat(18);
      $("#src-body").innerHTML = `<div class="cards">
        ${this.card(by.journal, `<p class="help" style="margin-top:0">Reads sshd, sudo, su, desktop logins, account changes and firewall drops from the systemd journal. Resumes from where it stopped after a restart.</p>`)}
        ${this.card(by.sensors, `
          <div class="form-row"><label class="field" style="flex:1"><span>Decoy ports</span><input class="input mono" id="src-ports" value="${esc(d.config.sensors.ports.join(", "))}"></label>
          <button class="btn" data-save="sensors">Save</button></div>
          <p class="help">Pick ports nothing on this host uses. Ports below 1024 need root. Test from another machine: <span class="mono">nmap -p ${esc(d.config.sensors.ports.join(","))} ${esc(host)}</span></p>`)}
        ${this.card(by.syslog, `
          <div class="form-row"><label class="field"><span>Listen address</span><input class="input mono" id="src-sy-host" value="${esc(sy.host)}" style="width:150px"></label>
          <label class="field"><span>Port (UDP + TCP)</span><input class="input mono" id="src-sy-port" value="${sy.port}" style="width:100px" inputmode="numeric"></label>
          <button class="btn" data-save="syslog">Save</button></div>
          <div class="sep"></div>
          <h3 style="font-size:13px;margin:0 0 8px">Forward logs from another Linux machine (rsyslog)</h3>
          ${code(`echo '*.* @@${host}:${sy.port}' | sudo tee /etc/rsyslog.d/90-mini-siem.conf\nsudo systemctl restart rsyslog`, "rsyslog config copied")}
          <p class="help">Routers, NAS boxes and firewalls: set the remote syslog server to <span class="mono">${esc(host)}</span>, port <span class="mono">${sy.port}</span>. Send one test line with:</p>
          ${code(`logger -n ${host} -P ${sy.port} -T "hello from $(hostname)"`)}
          ${(by.syslog.senders || []).length ? `<p class="help">Senders: ${by.syslog.senders.map(s => `<span class="mono">${esc(s.ip)}</span> (${fmt(s.messages)})`).join(", ")}</p>` : ""}`)}
        ${this.card(by.netmon, `
          <div class="form-row"><label class="field"><span>Scan every (seconds)</span><input class="input mono" id="src-nm-iv" value="${d.config.netmon.interval}" style="width:100px" inputmode="numeric"></label>
          <button class="btn" data-save="netmon">Save</button></div>
          <p class="help">Reads <span class="mono">/proc/net</span> for listening ports and connections. See the <a href="#/network">Network</a> page.</p>`)}
        ${this.card(by.files, `
          <div id="src-files">${files.map((f, i) => `<div class="form-row" style="margin-bottom:8px">
            <input class="input mono" style="flex:1;min-width:220px" data-file-path value="${esc(f.path)}" placeholder="/var/log/nginx/access.log" aria-label="Log file path">
            <select class="select" data-file-fmt aria-label="Format">${["auto", "web", "syslog"].map(o => `<option ${f.format === o ? "selected" : ""}>${o}</option>`).join("")}</select>
            <button class="btn btn-ghost btn-icon" data-file-del="${i}" aria-label="Remove file">${ICON.x}</button>
            ${f.path && fileStatus[f.path] ? `<span class="tag" style="width:100%">${stateDot(fileStatus[f.path].state)}${fileStatus[f.path].state === "error" ? esc(fileStatus[f.path].error) : `${fmt(fileStatus[f.path].lines)} lines read`}</span>` : ""}
          </div>`).join("")}</div>
          <div class="form-row"><button class="btn btn-sm" id="src-file-add">Add file</button><button class="btn" data-save="files">Save files</button></div>
          <p class="help">Web access logs (nginx/Apache combined format) feed the web scanning and attack-pattern rules. Only new lines are read; rotation is handled. The file must be readable by this user.</p>`, false)}
        ${this.card(by.ingest, `
          <label class="field"><span>Endpoint</span></label>${code(d.ingest_url)}
          <div class="form-row" style="margin-top:12px"><label class="field" style="flex:1"><span>Token</span>
            <input class="input mono" id="src-token" value="${esc(tokenMasked)}" readonly></label>
            <button class="btn" id="src-token-show">Show</button><button class="btn" data-copy="${esc(d.ingest_token)}" data-copy-label="Token copied">${ICON.copy}Copy</button>
            <button class="btn btn-danger" id="src-token-rotate">Rotate</button></div>
          <p class="help">Send JSON events from scripts, cron jobs or other tools:</p>
          ${code(`curl -X POST ${d.ingest_url} \\\n  -H "Authorization: Bearer ${tokenMasked}" -H "Content-Type: application/json" \\\n  -d '{"message":"backup job failed","program":"backup","severity":"medium"}'`)}
          <p class="help">Fields: <span class="mono">message</span> (required), <span class="mono">program, host, src_ip, user, severity, category, action, outcome, dst_port, ts</span>. Lines from known programs (e.g. sshd) are parsed and feed the detection rules. Plain-text bodies are read as syslog lines.</p>`)}
        ${this.card(by.detection, `<p class="help" style="margin-top:0">Evaluates every stored event against the rules in <a href="#/settings">Settings</a>.</p>`, false)}
      </div>`;

      const body = $("#src-body");
      body.oninput = () => { this.dirty = true; };
      $$("[data-enable]", body).forEach(t => t.onchange = () => this.save({ sources: { [t.dataset.enable]: { enabled: t.checked } } },
        `${by[t.dataset.enable].label} ${t.checked ? "enabled" : "disabled"}`));
      $$("[data-restart]", body).forEach(b => b.onclick = async () => {
        b.disabled = true;
        try { await api(`/api/sources/${b.dataset.restart}/restart`, { method: "POST" }); toast(`${by[b.dataset.restart].label} restarted`); }
        catch (e) { fail(e); }
        this.refresh(true);
      });
      $$("[data-save]", body).forEach(b => b.onclick = () => {
        const k = b.dataset.save;
        if (k === "sensors") return this.save({ sources: { sensors: { ports: $("#src-ports").value.split(/[\s,]+/).filter(Boolean) } } }, "Decoy ports saved");
        if (k === "syslog") return this.save({ sources: { syslog: { host: $("#src-sy-host").value.trim(), port: $("#src-sy-port").value.trim() } } }, "Syslog settings saved");
        if (k === "netmon") return this.save({ sources: { netmon: { interval: $("#src-nm-iv").value.trim() } } }, "Scan interval saved");
        if (k === "files") {
          const rows = $$("#src-files .form-row").map(r => ({ path: $("[data-file-path]", r).value.trim(), format: $("[data-file-fmt]", r).value })).filter(f => f.path);
          return this.save({ sources: { files: rows } }, "Log files saved");
        }
      });
      $("#src-file-add").onclick = () => {
        this.d.config.files = $$("#src-files .form-row").map(r => ({ path: $("[data-file-path]", r).value, format: $("[data-file-fmt]", r).value }));
        this.d.config.files.push({ path: "", format: "auto" });
        this.dirty = true; this.render();
      };
      $$("[data-file-del]", body).forEach(b => b.onclick = () => {
        this.d.config.files = $$("#src-files .form-row").map(r => ({ path: $("[data-file-path]", r).value, format: $("[data-file-fmt]", r).value }));
        this.d.config.files.splice(+b.dataset.fileDel, 1);
        this.dirty = true; this.render();
      });
      $("#src-token-show").onclick = e => {
        const inp = $("#src-token"), showing = inp.value === d.ingest_token;
        inp.value = showing ? tokenMasked : d.ingest_token;
        e.target.textContent = showing ? "Show" : "Hide";
      };
      $("#src-token-rotate").onclick = async () => {
        if (!confirmInline($("#src-token-rotate"), "Rotate — old token stops working")) return;
        try { await api("/api/ingest/token", { method: "POST" }); toast("Token rotated", "Update every script that uses the old token."); this.refresh(true); }
        catch (e) { fail(e); }
      };
    },
    async save(body, msg) {
      try {
        const r = await api("/api/settings", { method: "PUT", body });
        toast(msg, r.restarted?.length ? `Restarted: ${esc(r.restarted.join(", "))}` : "");
        this.dirty = false;
        setTimeout(() => this.refresh(true), 600);
      } catch (e) { fail(e); }
    },
  };

  // two-step confirm without a modal: first click arms the button
  function confirmInline(btn, armedText) {
    if (btn.dataset.armed) { delete btn.dataset.armed; return true; }
    const orig = btn.innerHTML;
    btn.dataset.armed = "1";
    btn.textContent = armedText + "?";
    setTimeout(() => { if (btn.isConnected && btn.dataset.armed) { delete btn.dataset.armed; btn.innerHTML = orig; } }, 4000);
    return false;
  }

  // ---------- settings ----------
  pages.settings = {
    title: "Settings",
    async mount() {
      pageEl.innerHTML = `<div class="page-head"><h1>Settings</h1></div><div id="st-body"><div class="loading">Loading…</div></div>`;
      try { [this.d, this.audit] = await Promise.all([api("/api/settings"), api("/api/audit")]); } catch (e) { return fail(e); }
      if (current === this) this.render();
    },
    render() {
      const { config: c, rules, firewalld: fw } = this.d;
      const resp = c.response;
      const ipRules = new Set(["auth_bruteforce", "port_scan", "decoy_probe", "login_after_failures", "web_scan", "web_exploit", "console_bruteforce"]);
      const notif = "Notification" in window;
      $("#st-body").innerHTML = `
      <section class="panel mb"><div class="panel-head"><h2>Detection rules</h2><span class="meta">thresholds count events per entity inside the window</span></div>
        <div class="table-wrap"><table class="rules"><thead><tr><th>On</th><th>Rule</th><th>Threshold</th><th>Window (s)</th><th>Severity</th><th>Auto-block</th></tr></thead><tbody>
        ${rules.map(r => { const v = c.rules[r.key]; return `<tr data-rule="${r.key}">
          <td><label class="toggle"><input type="checkbox" data-f="enabled" ${v.enabled ? "checked" : ""}><span class="track"></span><span class="sr-only">Enable ${esc(r.name)}</span></label></td>
          <td><div class="rule-name">${esc(r.name)}</div><div class="rule-desc">${esc(r.description)}</div></td>
          <td>${"threshold" in v ? `<input class="input input-sm num" data-f="threshold" value="${v.threshold}" inputmode="numeric" aria-label="Threshold">` : '<span class="faint">any</span>'}</td>
          <td><input class="input input-sm num" data-f="window" value="${v.window}" inputmode="numeric" aria-label="Window in seconds"><div class="faint" style="font-size:11.5px;margin-top:3px">${dur(v.window)}</div></td>
          <td><select class="select input-sm" data-f="severity" aria-label="Severity">${["low", "medium", "high", "critical"].map(s => `<option ${s === v.severity ? "selected" : ""}>${s}</option>`).join("")}</select></td>
          <td>${ipRules.has(r.key) ? `<input type="checkbox" data-f="autoblock" ${resp.auto_block_rules.includes(r.key) ? "checked" : ""} aria-label="Auto-block for ${esc(r.name)}">` : '<span class="faint">—</span>'}</td></tr>`; }).join("")}
        </tbody></table></div></section>

      <div class="grid-2">
        <section class="panel"><div class="panel-head"><h2>Active response</h2></div><div class="panel-body" style="display:grid;gap:14px">
          <label class="toggle"><input type="checkbox" id="st-auto" ${resp.auto_block ? "checked" : ""}><span class="track"></span>Automatically block sources of the rules ticked above</label>
          <fieldset style="border:0;padding:0;margin:0;display:grid;gap:8px"><legend class="muted" style="font-size:12.5px;margin-bottom:6px">Enforcement</legend>
            <label class="toggle" style="gap:8px"><input type="radio" name="enf" value="app" ${resp.enforcement === "app" ? "checked" : ""} style="position:static;opacity:1;width:auto;height:auto">mini-siem only — console sign-in and decoy sensors refuse blocked IPs</label>
            <label class="toggle" style="gap:8px"><input type="radio" name="enf" value="firewalld" ${resp.enforcement === "firewalld" ? "checked" : ""} style="position:static;opacity:1;width:auto;height:auto">firewalld — reject all traffic from blocked IPs at the host firewall</label>
            <div class="callout ${fw.available ? "ok" : "warn"}">${esc(fw.reason)}</div>
          </fieldset>
          <label class="field"><span>Auto-block duration</span><select class="select" id="st-dur" style="width:200px">
            ${[[900, "15 minutes"], [3600, "1 hour"], [86400, "24 hours"], [604800, "7 days"], [0, "Until unblocked"]].map(([v, l]) => `<option value="${v}" ${+resp.block_duration === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
          <p class="help" style="margin:0">The allowlist is on the <a href="#/blocklist">Blocklist</a> page.</p>
        </div></section>
        <div class="stack">
          <section class="panel"><div class="panel-head"><h2>Data & notifications</h2></div><div class="panel-body" style="display:grid;gap:14px">
            <label class="field"><span>Keep events for (days)</span><input class="input num" id="st-ret" value="${c.retention_days}" style="width:120px" inputmode="numeric"></label>
            ${notif ? `<label class="toggle"><input type="checkbox" id="st-notif" ${localStorage.getItem("siem.notify") === "1" && Notification.permission === "granted" ? "checked" : ""}><span class="track"></span>Desktop notifications for new high and critical alerts</label>` : ""}
          </div></section>
          <section class="panel"><div class="panel-head"><h2>Change password</h2><span class="meta">${esc(this.d.user)}</span></div>
            <form class="panel-body" id="st-pw" style="display:grid;gap:12px">
              <label class="field"><span>Current password</span><input class="input" type="password" name="current" autocomplete="current-password" required></label>
              <label class="field"><span>New password</span><input class="input" type="password" name="new" autocomplete="new-password" minlength="10" required><small>At least 10 characters.</small></label>
              <div><button class="btn" type="submit">Change password</button></div>
            </form></section>
        </div>
      </div>

      <section class="panel"><div class="panel-head"><h2>Audit log</h2><span class="meta">who changed what</span></div>
        <div class="table-wrap tall"><table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>
        ${this.audit.entries.map(a => `<tr><td class="muted nowrap">${timeCell(a.ts)}</td><td>${esc(a.actor)}</td><td>${esc(a.action.replace(/_/g, " "))}</td>
          <td class="mono">${esc(a.target || "")}</td><td class="muted"><div class="truncate" style="max-width:420px" title="${esc(a.detail || "")}">${esc(a.detail || "")}</div></td></tr>`).join("") ||
          `<tr><td colspan="5" class="empty">No entries yet.</td></tr>`}
        </tbody></table></div></section>

      <div class="savebar"><span class="muted" id="st-dirty">Changes to rules and response apply as soon as you save.</span>
        <button class="btn btn-primary" id="st-save" style="margin-left:auto">Save settings</button></div>`;

      $("#st-body").addEventListener("input", () => { $("#st-dirty").textContent = "Unsaved changes"; });
      $("#st-save").onclick = async () => {
        const body = { rules: {}, response: {}, retention_days: $("#st-ret").value.trim() };
        const auto = [];
        $$("tr[data-rule]").forEach(tr => {
          const r = {};
          $$("[data-f]", tr).forEach(i => {
            if (i.dataset.f === "autoblock") { if (i.checked) auto.push(tr.dataset.rule); }
            else r[i.dataset.f] = i.type === "checkbox" ? i.checked : i.value.trim();
          });
          body.rules[tr.dataset.rule] = r;
        });
        body.response = { auto_block: $("#st-auto").checked, auto_block_rules: auto,
          enforcement: $('input[name="enf"]:checked').value, block_duration: +$("#st-dur").value };
        try {
          await api("/api/settings", { method: "PUT", body });
          toast("Settings saved");
          this.mount();
        } catch (e) { fail(e); }
      };
      $("#st-pw").onsubmit = async e => {
        e.preventDefault();
        const f = new FormData(e.target);
        try {
          await api("/api/account/password", { method: "POST", body: { current: f.get("current"), new: f.get("new") } });
          toast("Password changed");
          e.target.reset();
          document.querySelector(".banner")?.remove();
        } catch (err) { fail(err); }
      };
      $("#st-notif")?.addEventListener("change", async e => {
        if (e.target.checked) {
          const p = await Notification.requestPermission();
          if (p !== "granted") { e.target.checked = false; toast("Notifications blocked", "Allow notifications for this site in your browser settings.", "error"); return; }
          localStorage.setItem("siem.notify", "1");
          new Notification("mini-siem", { body: "Desktop notifications are on." });
        } else localStorage.setItem("siem.notify", "0");
      });
    },
  };

  // =====================================================================
  // drawers: alert detail and IP investigation
  // =====================================================================

  function detailsList(d) {
    const entries = Object.entries(d || {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && !v.length));
    if (!entries.length) return "";
    const label = k => ({ failures: "Failures", users: "Usernames tried", attempted_users: "Usernames tried", ports: "Ports touched",
      port: "Port", user: "Logged in as", errors: "Error responses", requests: "Requests seen", message: "Detail" }[k] || cap(k.replace(/_/g, " ")));
    return entries.map(([k, v]) => `<dt>${esc(label(k))}</dt><dd class="${Array.isArray(v) || k === "port" ? "mono" : ""}">${esc(Array.isArray(v) ? v.join(", ") : v)}</dd>`).join("");
  }

  function evList(events, empty = "No events.") {
    if (!events.length) return `<div class="empty">${empty}</div>`;
    return `<ul class="evlist">${events.map(e => `<li><time title="${esc(tFull(e.ts))}">${esc(tShort(e.ts))}</time>
      <div><div>${esc(e.message)}</div><div class="faint" style="font-size:12px;margin-top:2px">${esc(SOURCE_LABEL[e.source] || e.source)}${e.program ? ` · ${esc(e.program)}` : ""}${e.src_ip ? " · " + ipLink(e.src_ip) : ""}${e.user ? ` · user <span class="mono">${esc(e.user)}</span>` : ""}</div></div></li>`).join("")}</ul>`;
  }

  function openAlert(id) {
    const ctx = {
      async load() {
        let d;
        try { d = await api(`/api/alerts/${id}`); } catch (e) { closeDrawer(); return fail(e); }
        if (drawerCtx !== ctx) return;
        const a = d.alert, isIP = a.entity_type === "ip";
        const blocked = d.block && (!d.block.expires || d.block.expires > Date.now() / 1000);
        const el = setDrawer(`${drawerHead(sev(a.severity), esc(a.title))}
          <div class="drawer-body">
            <div class="actions-row">${status(a.status)}<span class="faint">·</span>
              ${a.status !== "acknowledged" && a.status !== "resolved" ? `<button class="btn btn-sm" data-st="acknowledged">Acknowledge</button>` : ""}
              ${a.status !== "resolved" ? `<button class="btn btn-sm" data-st="resolved">${ICON.check}Resolve</button>` : `<button class="btn btn-sm" data-st="open">Reopen</button>`}
            </div>
            <dl class="kv">
              <dt>Rule</dt><dd>${esc(a.rule_name)}<div class="faint" style="font-size:12px">${esc(a.rule_description)}</div></dd>
              <dt>${isIP ? "Source IP" : a.entity_type === "user" ? "Account" : "Entity"}</dt><dd>${isIP ? ipLink(a.entity) : `<span class="mono">${esc(a.entity || "—")}</span>`}</dd>
              <dt>First seen</dt><dd>${esc(tFull(a.first_seen))}</dd>
              <dt>Last seen</dt><dd>${esc(tFull(a.last_seen))} <span class="faint">(${ago(a.last_seen)})</span></dd>
              <dt>Evidence</dt><dd>${fmt(a.event_count)} event${a.event_count === 1 ? "" : "s"}</dd>
              ${detailsList(a.details)}
            </dl>
            ${isIP ? `<div><h3>Response</h3>
              ${d.allowlisted ? `<div class="callout">This IP is on the allowlist, so it is never blocked automatically or by hand.</div>`
                : blocked ? `<div class="callout bad"><strong>Blocked</strong> ${d.block.expires ? `until ${esc(tFull(d.block.expires))}` : "until unblocked"} · enforced by ${d.block.method === "firewalld" ? "firewalld" : "mini-siem"}${d.block.error ? `<br>${esc(d.block.error)}` : ""}</div>
                  <div class="actions-row" style="margin-top:10px"><button class="btn btn-sm" data-unblock-ip>Unblock</button></div>`
                : `<div class="actions-row"><button class="btn btn-danger btn-sm" data-block-ip="86400">${ICON.ban}Block for 24 h</button>
                   <button class="btn btn-sm" data-block-ip="0">Block until removed</button></div>`}
            </div>` : ""}
            <div><h3>Analyst note</h3><textarea class="textarea" id="al-note" placeholder="What you checked, what you decided">${esc(a.note || "")}</textarea>
              <div style="margin-top:8px"><button class="btn btn-sm" id="al-note-save">Save note</button></div></div>
            <div><h3 style="display:flex;align-items:center">Evidence<a class="btn btn-ghost btn-sm" style="margin-left:auto" href="#/events?alert_id=${a.id}&range=" data-close>Open in Events</a></h3>
              ${evList(d.events)}</div>
          </div>`);
        if (!el) return;
        $$("[data-st]", el).forEach(b => b.onclick = async () => {
          try { await api(`/api/alerts/${id}`, { method: "PATCH", body: { status: b.dataset.st } }); toast(`Alert ${STATUS_LABEL[b.dataset.st].toLowerCase()}`); refreshPulse(); ctx.load(); current?.refresh?.(); }
          catch (e) { fail(e); }
        });
        $("#al-note-save", el).onclick = async () => {
          try { await api(`/api/alerts/${id}`, { method: "PATCH", body: { note: $("#al-note", el).value } }); toast("Note saved"); }
          catch (e) { fail(e); }
        };
        $$("[data-block-ip]", el).forEach(b => b.onclick = async () => {
          try { const r = await api("/api/blocks", { method: "POST", body: { ip: a.entity, reason: a.title, alert_id: a.id, duration: +b.dataset.blockIp } }); toast("Blocked", esc(r.message)); refreshPulse(); ctx.load(); }
          catch (e) { fail(e); }
        });
        $("[data-unblock-ip]", el)?.addEventListener("click", async () => {
          try { await api(`/api/blocks/${encodeURIComponent(a.entity)}`, { method: "DELETE" }); toast("Unblocked"); refreshPulse(); ctx.load(); }
          catch (e) { fail(e); }
        });
      },
    };
    openDrawer(ctx);
  }

  function openIP(ip) {
    const ctx = {
      async load() {
        let d;
        try { d = await api(`/api/ip/${encodeURIComponent(ip)}`); } catch (e) { closeDrawer(); return fail(e); }
        if (drawerCtx !== ctx) return;
        const s = d.stats || {};
        const blocked = d.block && (!d.block.expires || d.block.expires > Date.now() / 1000);
        const SCOPE = { public: "Public internet", private: "Private network", loopback: "This machine", special: "Special-purpose" };
        const el = setDrawer(`${drawerHead(`<span class="faint">IP address</span>`, `<span class="mono">${esc(d.ip)}</span>`)}
          <div class="drawer-body">
            <div class="actions-row"><span class="pill">${SCOPE[d.scope]}</span>
              ${blocked ? '<span class="pill bad">Blocked</span>' : ""}${d.allowlisted ? '<span class="pill ok">Allowlisted</span>' : ""}
              <span id="ip-rdns" class="faint" style="font-size:12.5px"></span>
              <button class="btn btn-ghost btn-sm" id="ip-rdns-btn">Reverse DNS</button>
              <button class="btn btn-ghost btn-sm" data-copy="${esc(d.ip)}" data-copy-label="IP copied">${ICON.copy}Copy</button></div>
            <div class="stats4">
              <div><b>${fmt(s.events)}</b><span>events</span></div><div><b>${fmt(s.failures)}</b><span>failures</span></div>
              <div><b>${fmt(s.logins)}</b><span>successful logins</span></div><div><b>${fmt(d.alerts.length)}</b><span>alerts</span></div></div>
            <dl class="kv"><dt>First seen</dt><dd>${s.first_seen ? esc(tFull(s.first_seen)) : "—"}</dd>
              <dt>Last seen</dt><dd>${s.last_seen ? `${esc(tFull(s.last_seen))} <span class="faint">(${ago(s.last_seen)})</span>` : "—"}</dd>
              ${d.users.length ? `<dt>Usernames</dt><dd class="mono">${d.users.map(u => `${esc(u.user)}${u.failures ? ` <span class="faint">(${u.failures} failed)</span>` : ""}`).join(", ")}</dd>` : ""}
              ${d.ports.length ? `<dt>Ports</dt><dd class="mono">${d.ports.map(p => `${p.port} <span class="faint">×${p.n}</span>`).join(", ")}</dd>` : ""}
              ${d.breakdown.length ? `<dt>Activity</dt><dd>${d.breakdown.map(b => `${esc(b.category)} · ${esc((b.action || "").replace(/_/g, " "))} <span class="faint">×${b.n}</span>`).join("<br>")}</dd>` : ""}
            </dl>
            <div><h3>Response</h3>
              ${d.allowlisted ? `<div class="callout">On the allowlist — never blocked.</div>`
                : blocked ? `<div class="callout bad"><strong>Blocked</strong> ${d.block.expires ? `until ${esc(tFull(d.block.expires))}` : "until unblocked"}. Reason: ${esc(d.block.reason)}</div>
                  <div class="actions-row" style="margin-top:10px"><button class="btn btn-sm" id="ip-unblock">Unblock</button></div>`
                : `<div class="actions-row"><button class="btn btn-danger btn-sm" data-dur="86400">${ICON.ban}Block for 24 h</button><button class="btn btn-sm" data-dur="0">Block until removed</button></div>`}
            </div>
            <div><h3>Alerts</h3>${d.alerts.length ? `<ul class="evlist">${d.alerts.map(a => `<li data-alert="${a.id}" style="cursor:pointer"><time>${esc(tShort(a.last_seen))}</time>
              <div>${sev(a.severity)} ${esc(a.title)} <span class="faint">· ${esc(STATUS_LABEL[a.status])}</span></div></li>`).join("")}</ul>` : `<div class="empty">No alerts for this IP.</div>`}</div>
            <div><h3 style="display:flex;align-items:center">Recent events<a class="btn btn-ghost btn-sm" style="margin-left:auto" href="#/events?src_ip=${encodeURIComponent(d.ip)}&range=" data-close>All events</a></h3>${evList(d.events)}</div>
          </div>`);
        if (!el) return;
        $("#ip-rdns-btn", el).onclick = async e => {
          e.target.disabled = true;
          $("#ip-rdns", el).textContent = "Looking up…";
          try { const r = await api(`/api/ip/${encodeURIComponent(ip)}/rdns`); $("#ip-rdns", el).textContent = r.hostname || r.error; }
          catch (err) { $("#ip-rdns", el).textContent = err.message; }
        };
        $$("[data-dur]", el).forEach(b => b.onclick = async () => {
          try { const r = await api("/api/blocks", { method: "POST", body: { ip, reason: "Blocked from IP investigation", duration: +b.dataset.dur } }); toast("Blocked", esc(r.message)); refreshPulse(); ctx.load(); }
          catch (e) { fail(e); }
        });
        $("#ip-unblock", el)?.addEventListener("click", async () => {
          try { await api(`/api/blocks/${encodeURIComponent(ip)}`, { method: "DELETE" }); toast("Unblocked"); refreshPulse(); ctx.load(); }
          catch (e) { fail(e); }
        });
      },
    };
    openDrawer(ctx);
  }

  // =====================================================================
  // router & pulse
  // =====================================================================

  function route() {
    const [path, qs] = (location.hash.replace(/^#\/?/, "") || "overview").split("?");
    const name = pages[path] ? path : "overview";
    if (current) { clearInterval(current.timer); current.timer = null; }
    if (drawerCtx) { drawerRoot.innerHTML = ""; drawerCtx = null; }
    current = pages[name];
    $$(".nav a").forEach(a => a.dataset.route === name ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
    document.title = `${current.title} · mini-siem`;
    window.scrollTo(0, 0);
    current.mount(new URLSearchParams(qs || ""));
  }
  window.addEventListener("hashchange", route);
  let rz;
  window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => current?.onResize?.(), 120); });

  let pulse = null;
  async function refreshPulse() {
    let p;
    try { p = await api("/api/pulse"); } catch { $("#health-dot").className = "dot bad"; $("#health-text").textContent = "Server unreachable"; return; }
    const prev = pulse;
    pulse = p;
    const na = $("#nav-alerts");
    na.hidden = !p.open_alerts;
    na.textContent = p.open_alerts;
    na.classList.toggle("hot", !!(p.alert_counts.critical || p.alert_counts.high));
    const nb = $("#nav-blocks");
    nb.hidden = !p.blocked;
    nb.textContent = p.blocked;
    $("#health-dot").className = `dot ${p.sources_error.length ? "bad" : "ok"}`;
    $("#health-text").textContent = p.sources_error.length ? `${p.sources_error.length} source${p.sources_error.length > 1 ? "s" : ""} failing` : "All sources running";
    if (prev && p.max_alert_id > prev.max_alert_id) {
      const fresh = p.latest_alerts.filter(a => a.id > prev.max_alert_id).reverse();
      fresh.forEach(a => {
        const t = toast(`New ${a.severity} alert`, esc(a.title), "alert", 9000);
        t.style.cursor = "pointer";
        t.querySelector(".t-body").onclick = () => { openAlert(a.id); t.remove(); };
        if (localStorage.getItem("siem.notify") === "1" && "Notification" in window && Notification.permission === "granted" &&
            (a.severity === "high" || a.severity === "critical")) {
          const n = new Notification(`mini-siem: ${a.severity} alert`, { body: a.title, tag: `alert-${a.id}` });
          n.onclick = () => { window.focus(); openAlert(a.id); };
        }
      });
    }
    current?.onPulse?.(p, prev);
  }
  route();
  refreshPulse();
  setInterval(refreshPulse, 4000);
})();
