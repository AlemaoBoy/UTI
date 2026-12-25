//! HTML rendering for the internal `oni://` pages.

use crate::{Data, ErrorInfo, HistoryRow, Page, TorStateView};

/// Content-Security-Policy applied to every internal page.
pub const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

const CSS: &str = r#"
:root {
  color-scheme: dark;
  --bg: #171c24;
  --bg-deep: #0f1319;
  --bg-field: #0f141a;
  --bg-card: #1a202a;
  --line: #28303d;
  --line-strong: #3a4658;
  --text: #e9eff6;
  --text-dim: #a3b0c2;
  --text-faint: #758396;
  --accent: #2dd4bf;
  --accent-2: #38bdf8;
  --accent-soft: rgba(45, 212, 191, 0.16);
  --danger: #f87171;
  --danger-soft: rgba(248, 113, 113, 0.12);
  --warn: #fbbf24;
  --warn-soft: rgba(251, 191, 36, 0.1);
  --hover: rgba(255, 255, 255, 0.065);
  --focus: #5eead4;
}
*, *::before, *::after { box-sizing: border-box; }
html { min-height: 100%; background: var(--bg-deep); }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: radial-gradient(1100px 520px at 50% -160px, #1d2633 0%, var(--bg) 55%, var(--bg-deep) 100%);
  color: var(--text);
  font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; }
a:hover { color: var(--focus); text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
.site-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 22px;
  width: 100%;
  max-width: 880px;
  margin: 0 auto;
  padding: 20px 24px 14px;
  border-bottom: 1px solid var(--line);
}
.brand {
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--text);
  line-height: 1;
}
.brand:hover { color: var(--accent); text-decoration: none; }
.site-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.site-nav a {
  padding: 5px 10px;
  border-radius: 8px;
  color: var(--text-dim);
  font-size: 13px;
  transition: background-color 120ms ease, color 120ms ease;
}
.site-nav a:hover { background: var(--hover); color: var(--text); text-decoration: none; }
.site-nav a[aria-current="page"] {
  background: var(--accent-soft);
  color: var(--focus);
  font-weight: 600;
}
main.page {
  flex: 1 1 auto;
  width: 100%;
  max-width: 880px;
  margin: 0 auto;
  padding: 28px 24px 40px;
}
.site-footer {
  width: 100%;
  max-width: 880px;
  margin: 0 auto;
  padding: 16px 24px 24px;
  border-top: 1px solid var(--line);
  color: var(--text-faint);
  font-size: 12px;
}
h1 { margin: 0 0 6px; font-size: 26px; font-weight: 650; letter-spacing: -0.01em; }
h2 { margin: 0 0 12px; font-size: 16px; font-weight: 600; }
h3 { margin: 0 0 6px; font-size: 15px; font-weight: 600; }
p { margin: 0 0 12px; color: var(--text-dim); }
p:last-child { margin-bottom: 0; }
.lead { color: var(--text-dim); font-size: 15px; }
.muted { color: var(--text-faint); }
.small { font-size: 12.5px; }
.card {
  background: var(--bg-card);
  border: 1px solid var(--line);
  border-radius: 14px;
  padding: 20px;
  margin-bottom: 18px;
}
.card > :last-child { margin-bottom: 0; }
.stack { display: flex; flex-direction: column; gap: 18px; }
.row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.spread { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 36px;
  padding: 0 16px;
  border: 1px solid rgba(45, 212, 191, 0.5);
  border-radius: 9px;
  background: var(--accent);
  color: #06211e;
  font: inherit;
  font-weight: 600;
  font-size: 13.5px;
  cursor: pointer;
  transition: background-color 120ms ease, box-shadow 120ms ease, opacity 120ms ease;
}
.btn:hover { background: var(--focus); color: #06211e; }
.btn:active { background: var(--accent); }
.btn-ghost {
  background: transparent;
  color: var(--text);
  border-color: var(--line-strong);
}
.btn-ghost:hover { background: var(--hover); color: var(--text); }
.btn-danger {
  background: transparent;
  color: var(--danger);
  border-color: rgba(248, 113, 113, 0.5);
}
.btn-danger:hover, .btn-danger.is-danger {
  background: var(--danger-soft);
  color: #fecaca;
}
.btn:disabled {
  opacity: 0.45;
  cursor: default;
  pointer-events: none;
}
.hero { padding: 26px 0 8px; text-align: center; }
.hero .hero-brand {
  margin: 0;
  font-size: 56px;
  line-height: 1;
  font-weight: 750;
  letter-spacing: -0.04em;
  background: linear-gradient(100deg, var(--accent) 0%, var(--accent-2) 100%);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
}
.hero .tagline { margin: 10px 0 0; color: var(--text-dim); font-size: 15px; }
.search {
  display: flex;
  gap: 8px;
  margin: 24px auto 16px;
  max-width: 620px;
  padding: 6px;
  background: var(--bg-field);
  border: 1px solid var(--line);
  border-radius: 14px;
  transition: border-color 130ms ease, box-shadow 130ms ease;
}
.search:focus-within {
  border-color: rgba(45, 212, 191, 0.78);
  box-shadow: 0 0 0 3px var(--accent-soft);
}
.search input {
  flex: 1 1 auto;
  min-width: 0;
  height: 38px;
  padding: 0 12px;
  border: 0;
  outline: none;
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: 14.5px;
  caret-color: var(--accent);
}
.search input::placeholder { color: var(--text-faint); opacity: 1; }
.chips { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 11px;
  border: 1px solid var(--line);
  border-radius: 999px;
  background: rgba(15, 20, 26, 0.6);
  color: var(--text-dim);
  font-size: 12.5px;
  line-height: 1.4;
  white-space: nowrap;
}
.chip::before {
  content: "";
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--text-faint);
}
.chip-ok { color: var(--focus); border-color: rgba(45, 212, 191, 0.4); }
.chip-ok::before { background: var(--accent); }
.chip-warn { color: #fde68a; border-color: rgba(251, 191, 36, 0.4); }
.chip-warn::before { background: var(--warn); }
.chip-err { color: #fca5a5; border-color: rgba(248, 113, 113, 0.45); }
.chip-err::before { background: var(--danger); }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
  gap: 12px;
}
.shortcut {
  display: block;
  padding: 14px 16px;
  background: var(--bg-card);
  border: 1px solid var(--line);
  border-radius: 12px;
  transition: border-color 120ms ease, background-color 120ms ease;
}
.shortcut:hover {
  background: #1e2530;
  border-color: var(--line-strong);
  text-decoration: none;
}
.shortcut .shortcut-title { display: block; color: var(--text); font-weight: 600; font-size: 14px; }
.shortcut .shortcut-desc { display: block; margin-top: 2px; color: var(--text-faint); font-size: 12.5px; }
.section-title { margin: 26px 0 12px; font-size: 15px; font-weight: 600; color: var(--text); }
.list { list-style: none; margin: 0; padding: 0; }
.list > li {
  padding: 12px 0;
  border-top: 1px solid var(--line);
}
.list > li:first-child { border-top: 0; padding-top: 0; }
.list > li:last-child { padding-bottom: 0; }
.item-title { display: block; color: var(--text); font-weight: 600; overflow-wrap: anywhere; }
.item-title:hover { color: var(--accent); }
.item-meta {
  display: block;
  margin-top: 2px;
  color: var(--text-faint);
  font-size: 12.5px;
  overflow-wrap: anywhere;
}
.item-meta .sep { margin: 0 6px; color: var(--line-strong); }
.plain { color: var(--text); overflow-wrap: anywhere; }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 12px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: rgba(15, 20, 26, 0.6);
  color: var(--text-dim);
  font-size: 13px;
  font-weight: 600;
}
.badge::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--text-faint); }
.badge-ok { color: var(--focus); border-color: rgba(45, 212, 191, 0.45); }
.badge-ok::before { background: var(--accent); }
.badge-busy { color: #bae6fd; border-color: rgba(56, 189, 248, 0.45); }
.badge-busy::before { background: var(--accent-2); }
.badge-err { color: #fca5a5; border-color: rgba(248, 113, 113, 0.5); background: var(--danger-soft); }
.badge-err::before { background: var(--danger); }
.progress {
  height: 8px;
  margin-top: 14px;
  border-radius: 999px;
  background: var(--bg-field);
  border: 1px solid var(--line);
  overflow: hidden;
}
.progress > span {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--accent) 0%, var(--accent-2) 100%);
}
.error-box {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 9px;
  border: 1px solid rgba(248, 113, 113, 0.45);
  background: var(--danger-soft);
  color: #fecaca;
  font-size: 13px;
  overflow-wrap: anywhere;
}
.warn-box {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid rgba(251, 191, 36, 0.5);
  background: var(--warn-soft);
  color: #fde68a;
  font-size: 13.5px;
}
.warn-box strong { color: #fef3c7; }
.check {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  margin: 0 0 6px;
  color: var(--text);
  cursor: pointer;
}
.check input {
  flex: 0 0 auto;
  width: 17px;
  height: 17px;
  margin: 2px 0 0;
  accent-color: var(--accent);
  cursor: pointer;
}
.table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13.5px;
}
.table th, .table td {
  padding: 11px 10px;
  border-top: 1px solid var(--line);
  text-align: left;
  vertical-align: top;
}
.table tr:first-child th, .table tr:first-child td { border-top: 0; }
.table th {
  width: 34%;
  color: var(--text-faint);
  font-weight: 500;
  white-space: nowrap;
}
.table td { color: var(--text); overflow-wrap: anywhere; }
.table code, code {
  padding: 1px 5px;
  border-radius: 5px;
  background: var(--bg-field);
  border: 1px solid var(--line);
  color: var(--text);
  font-family: "Cascadia Mono", "Consolas", ui-monospace, monospace;
  font-size: 12.5px;
  overflow-wrap: anywhere;
}
.version-card .version-name { margin: 0; font-size: 38px; line-height: 1; font-weight: 750; letter-spacing: -0.03em; color: var(--accent); }
.version-card .version-number { margin: 8px 0 4px; color: var(--text); font-size: 15px; font-weight: 600; }
.licenses h2 { margin-bottom: 6px; }
.licenses .license-meta { color: var(--text-faint); font-size: 12.5px; margin-bottom: 8px; }
.empty {
  padding: 22px;
  border: 1px dashed var(--line);
  border-radius: 12px;
  color: var(--text-faint);
  text-align: center;
}
.notfound { text-align: center; padding: 34px 0 8px; }
.notfound .code { margin: 0; font-size: 54px; font-weight: 750; color: var(--accent); line-height: 1; letter-spacing: -0.03em; }
.notfound p { margin-top: 12px; }
[hidden] { display: none !important; }
.filter-row { margin: 18px 0 0; }
.filter-input {
  width: 100%;
  background: var(--bg-field);
  color: var(--text);
  border: 1px solid var(--line-strong);
  border-radius: 10px;
  padding: 10px 12px;
  font: inherit;
  font-size: 14px;
}
.filter-input:focus { outline: none; border-color: var(--focus); box-shadow: 0 0 0 3px var(--accent-soft); }
.perm-form { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.perm-form input, .perm-form select {
  background: var(--bg-field);
  color: var(--text);
  border: 1px solid var(--line-strong);
  border-radius: 10px;
  padding: 10px 12px;
  font: inherit;
  font-size: 14px;
}
.perm-form input { flex: 1 1 200px; min-width: 0; }
.perm-form select { flex: 0 1 auto; }
.stat-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}
.stat {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 14px 16px;
  background: var(--bg-card);
  border: 1px solid var(--line);
  border-radius: 12px;
}
.stat-value { color: var(--text); font-size: 22px; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.stat-label { color: var(--text-faint); font-size: 12.5px; }
.count-cell { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.errorpage .lead { max-width: 640px; margin-left: auto; margin-right: auto; }
.errorpage code { overflow-wrap: anywhere; }
@media (max-width: 640px) {
  .site-header { padding: 16px 16px 12px; }
  main.page { padding: 20px 16px 30px; }
  .site-footer { padding: 14px 16px 20px; }
  .hero .hero-brand { font-size: 44px; }
  .card { padding: 16px; }
  .table th { width: auto; display: block; padding-bottom: 0; border-top: 0; }
  .table td { display: block; padding-top: 2px; border-top: 0; }
  .table tr { display: block; padding: 10px 0; border-top: 1px solid var(--line); }
  .table tr:first-child { border-top: 0; padding-top: 0; }
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
"#;

/// Common inline script: IPC bridge for navigation, search, Tor actions,
/// route toggle, two-click history clear, and `<time data-ms>` formatting.
const SCRIPT: &str = r#"
(function () {
  "use strict";
  function send(msg) { window.ipc.postMessage(JSON.stringify(msg)); }

  document.addEventListener("click", function (e) {
    var target = e.target;
    var link = target && target.closest ? target.closest('a[href^="oni://"]') : null;
    if (!link) return;
    e.preventDefault();
    var href = link.getAttribute("href");
    if (href) send({type:"internal",action:"navigate",url:href});
  });

  var form = document.getElementById("search-form");
  if (form) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var input = document.getElementById("q");
      var value = input ? input.value.trim() : "";
      if (value) {
        send({type:"internal",action:"search",query:value});
      } else if (input) {
        input.focus();
      }
    });
  }

  var actions = document.querySelectorAll("[data-oni-action]");
  for (var i = 0; i < actions.length; i++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var action = btn.getAttribute("data-oni-action");
        if (action === "torStart") send({type:"internal",action:"torStart"});
        else if (action === "torStop") send({type:"internal",action:"torStop"});
        else if (action === "adblockReset") send({type:"internal",action:"adblockReset"});
        else if (action === "adblockUpdate") send({type:"internal",action:"adblockUpdate"});
      });
    })(actions[i]);
  }

  var routeAll = document.getElementById("route-all");
  if (routeAll) {
    routeAll.addEventListener("change", function () {
      send({type:"internal",action:"setRouteAll",enabled:!!routeAll.checked});
    });
  }

  var clearBtn = document.getElementById("clear-history");
  if (clearBtn) {
    var armed = false;
    var timer = null;
    var normalLabel = clearBtn.getAttribute("data-label") || "Limpar histórico";
    var reset = function () {
      armed = false;
      timer = null;
      clearBtn.textContent = normalLabel;
      clearBtn.classList.remove("is-danger");
      clearBtn.setAttribute("aria-pressed", "false");
    };
    clearBtn.addEventListener("click", function () {
      if (!armed) {
        armed = true;
        clearBtn.textContent = "Confirmar limpeza?";
        clearBtn.classList.add("is-danger");
        clearBtn.setAttribute("aria-pressed", "true");
        timer = window.setTimeout(reset, 4000);
        return;
      }
      if (timer) window.clearTimeout(timer);
      send({type:"internal",action:"historyClear"});
    });
  }

  var filter = document.getElementById("history-filter");
  var historyList = document.getElementById("history-list");
  if (filter && historyList) {
    var noMatch = document.getElementById("history-no-match");
    var items = historyList.querySelectorAll("li[data-filter]");
    var applyFilter = function () {
      var q = filter.value.trim().toLowerCase();
      var shown = 0;
      for (var k = 0; k < items.length; k++) {
        var hay = items[k].getAttribute("data-filter") || "";
        var hit = !q || hay.indexOf(q) !== -1;
        items[k].hidden = !hit;
        if (hit) shown++;
      }
      if (noMatch) noMatch.hidden = shown !== 0;
    };
    filter.addEventListener("input", applyFilter);
    applyFilter();
  }

  var permForm = document.getElementById("perm-form");
  if (permForm) {
    permForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var hostEl = document.getElementById("perm-host");
      var kindEl = document.getElementById("perm-kind");
      var allowEl = document.getElementById("perm-allowed");
      var host = hostEl ? hostEl.value.trim() : "";
      if (!host) {
        if (hostEl) hostEl.focus();
        return;
      }
      send({
        type: "internal",
        action: "permissionSet",
        host: host,
        kind: kindEl ? kindEl.value : "outros",
        allowed: allowEl ? allowEl.value === "allow" : false
      });
    });
  }

  document.addEventListener("click", function (e) {
    var target = e.target;
    var btn = target && target.closest ? target.closest("[data-perm-remove]") : null;
    if (!btn) return;
    var host = btn.getAttribute("data-host") || "";
    var kind = btn.getAttribute("data-kind") || "";
    if (host && kind) send({type: "internal", action: "permissionClear", host: host, kind: kind});
  });

  var adblockToggle = document.getElementById("adblock-toggle");
  if (adblockToggle) {
    adblockToggle.addEventListener("change", function () {
      send({type: "internal", action: "adblockToggle", enabled: !!adblockToggle.checked});
    });
  }

  var adblockForm = document.getElementById("adblock-allow-form");
  if (adblockForm) {
    adblockForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var hostEl = document.getElementById("adblock-allow-host");
      var host = hostEl ? hostEl.value.trim() : "";
      if (!host) {
        if (hostEl) hostEl.focus();
        return;
      }
      send({type: "internal", action: "adblockAllow", host: host});
    });
  }

  document.addEventListener("click", function (e) {
    var target = e.target;
    var btn = target && target.closest ? target.closest("[data-adblock-remove]") : null;
    if (!btn) return;
    var host = btn.getAttribute("data-host") || "";
    if (host) send({type: "internal", action: "adblockRemove", host: host});
  });

  var sourceBoxes = document.querySelectorAll("[data-adblock-source]");
  for (var s = 0; s < sourceBoxes.length; s++) {
    (function (box) {
      box.addEventListener("change", function () {
        var id = box.getAttribute("data-id") || "";
        if (id) send({type: "internal", action: "adblockSourceToggle", id: id, enabled: !!box.checked});
      });
    })(sourceBoxes[s]);
  }

  var privacyBoxes = document.querySelectorAll("[data-privacy-action]");
  for (var p = 0; p < privacyBoxes.length; p++) {
    (function (box) {
      box.addEventListener("change", function () {
        var action = box.getAttribute("data-privacy-action") || "";
        if (action) send({type: "internal", action: action, enabled: !!box.checked});
      });
    })(privacyBoxes[p]);
  }

  var retentionForm = document.getElementById("retention-form");
  if (retentionForm) {
    retentionForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var readDays = function (id, fallback) {
        var el = document.getElementById(id);
        var raw = el && el.value ? el.value.trim() : "";
        var n = raw === "" ? NaN : Number(raw);
        if (!isFinite(n) || n < 0) return fallback;
        return Math.floor(Math.min(n, 36500));
      };
      send({
        type: "internal",
        action: "setRetention",
        historyDays: readDays("retention-history", 90),
        capturesDays: readDays("retention-captures", 30),
        reportsDays: readDays("retention-reports", 180)
      });
    });
  }

  document.addEventListener("click", function (e) {
    var target = e.target;
    var btn = target && target.closest ? target.closest("[data-data-action]") : null;
    if (!btn) return;
    var action = btn.getAttribute("data-data-action") || "";
    if (action === "exportReports") send({type: "internal", action: "exportReports"});
  });

  var backupForm = document.getElementById("backup-form");
  if (backupForm) {
    backupForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var pw = document.getElementById("backup-password");
      var value = pw ? pw.value : "";
      if (!value || value.length < 8 || value.length > 128) {
        if (pw) pw.focus();
        return;
      }
      send({type: "internal", action: "createBackup", password: value});
    });
  }

  var restoreBtn = document.getElementById("restore-backup");
  if (restoreBtn) {
    restoreBtn.addEventListener("click", function () {
      var pw = document.getElementById("backup-password");
      var value = pw ? pw.value : "";
      if (!value || value.length < 8 || value.length > 128) {
        if (pw) pw.focus();
        return;
      }
      send({type: "internal", action: "restoreBackup", password: value});
    });
  }

  var wipeBtn = document.getElementById("wipe-data");
  if (wipeBtn) {
    var wipeArmed = false;
    var wipeTimer = null;
    var wipeLabel = wipeBtn.getAttribute("data-label") || "Apagar dados";
    var wipeReset = function () {
      wipeArmed = false;
      wipeTimer = null;
      wipeBtn.textContent = wipeLabel;
      wipeBtn.classList.remove("is-danger");
      wipeBtn.setAttribute("aria-pressed", "false");
    };
    wipeBtn.addEventListener("click", function () {
      if (!wipeArmed) {
        wipeArmed = true;
        wipeBtn.textContent = "Confirmar wipe?";
        wipeBtn.classList.add("is-danger");
        wipeBtn.setAttribute("aria-pressed", "true");
        wipeTimer = window.setTimeout(wipeReset, 4000);
        return;
      }
      if (wipeTimer) window.clearTimeout(wipeTimer);
      send({type: "internal", action: "wipeData", confirm: true});
    });
  }

  var times = document.querySelectorAll("time[data-ms]");
  for (var j = 0; j < times.length; j++) {
    var el = times[j];
    var raw = el.getAttribute("data-ms");
    if (raw === null || raw === "") {
      el.textContent = "—";
      continue;
    }
    var ms = Number(raw);
    if (!isFinite(ms)) el.textContent = "—";
    else el.textContent = new Date(ms).toLocaleString("pt-BR");
  }
})();
"#;

/// Escapes `& < > " '` for HTML text and attribute contexts.
pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes dynamic text for HTML text and attribute contexts.
pub(crate) fn escape(input: &str) -> String {
    html_escape(input)
}

/// Human-friendly URL for display: drops the scheme and leading `www.`,
/// and trims a trailing slash.
pub(crate) fn friendly_url(url: &str) -> String {
    let trimmed = url.trim();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = strip_prefix_ci(trimmed, scheme) {
            let rest = strip_prefix_ci(rest, "www.").unwrap_or(rest);
            let cleaned = rest.trim_end_matches('/');
            return if cleaned.is_empty() {
                trimmed.to_string()
            } else {
                cleaned.to_string()
            };
        }
    }
    trimmed.to_string()
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// Only `http://`, `https://`, and `oni://` URLs may appear in `href`.
pub(crate) fn is_safe_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    ["http://", "https://", "oni://"].iter().any(|scheme| {
        trimmed
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
    })
}

/// Renders an external link when the URL is safe, otherwise plain escaped text.
fn external_link(url: &str, label: &str, class: &str) -> String {
    let escaped_label = escape(label);
    if is_safe_url(url) {
        let href = escape(url.trim());
        if class.is_empty() {
            format!(
                "<a href=\"{href}\" target=\"_blank\" rel=\"noopener noreferrer\">{escaped_label}</a>"
            )
        } else {
            format!(
                "<a class=\"{}\" href=\"{href}\" target=\"_blank\" rel=\"noopener noreferrer\">{escaped_label}</a>",
                escape(class)
            )
        }
    } else if class.is_empty() {
        format!("<span class=\"plain\">{escaped_label}</span>")
    } else {
        format!(
            "<span class=\"{} plain\">{escaped_label}</span>",
            escape(class)
        )
    }
}

/// Internal link to a known page, intercepted by the common script.
fn internal_link(page: Page, label: &str, class: &str) -> String {
    let href = crate::page_url(page);
    let escaped_label = escape(label);
    if class.is_empty() {
        format!("<a href=\"{href}\">{escaped_label}</a>")
    } else {
        format!(
            "<a class=\"{}\" href=\"{href}\">{escaped_label}</a>",
            escape(class)
        )
    }
}

/// Builds the shared page shell around `content`.
fn shell(current: Option<Page>, title: &str, content: &str, data: &Data) -> String {
    let mut out = String::with_capacity(CSS.len() + SCRIPT.len() + content.len() + 4096);
    out.push_str("<!doctype html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta name=\"color-scheme\" content=\"dark\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"");
    out.push_str(CSP);
    out.push_str("\">\n<title>");
    out.push_str(&escape(title));
    out.push_str(" — oni</title>\n<style>");
    out.push_str(CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    out.push_str("<header class=\"site-header\">\n");
    out.push_str("<a class=\"brand\" href=\"oni://start\">oni</a>\n");
    out.push_str("<nav class=\"site-nav\" aria-label=\"Páginas internas\">\n");
    for page in Page::NAV {
        let label = nav_label(page);
        let current_attr = if current == Some(page) {
            " aria-current=\"page\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<a href=\"{}\"{}>{}</a>\n",
            crate::page_url(page),
            current_attr,
            escape(label)
        ));
    }
    out.push_str("</nav>\n</header>\n");

    out.push_str("<main class=\"page\">\n");
    out.push_str(content);
    out.push_str("\n</main>\n");

    out.push_str("<footer class=\"site-footer\">oni v");
    out.push_str(&escape(&data.version));
    out.push_str(" · páginas internas locais · nenhuma requisição de rede</footer>\n");
    out.push_str("<script>");
    out.push_str(SCRIPT);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}

fn nav_label(page: Page) -> &'static str {
    match page {
        Page::Start => "Início",
        Page::Tor => "Tor",
        Page::Leak => "Diagnóstico",
        Page::History => "Histórico",
        Page::Downloads => "Downloads",
        Page::Permissions => "Permissões",
        Page::Adblock => "Adblock",
        Page::Settings => "Configurações",
        Page::Error => "Erro",
        Page::Version => "Versão",
        Page::Licenses => "Licenças",
        Page::NotFound => "Não encontrado",
    }
}

fn page_title(page: Page) -> &'static str {
    match page {
        Page::Start => "Início",
        Page::Version => "Versão",
        Page::Licenses => "Licenças",
        Page::Tor => "Tor",
        Page::Leak => "Diagnóstico de vazamento",
        Page::History => "Histórico",
        Page::Downloads => "Downloads",
        Page::Permissions => "Permissões",
        Page::Adblock => "Adblock",
        Page::Settings => "Configurações",
        Page::Error => "Erro de navegação",
        Page::NotFound => "Página não encontrada",
    }
}

fn render_page(page: Page, error: &ErrorInfo, data: &Data) -> String {
    let content = match page {
        Page::Start => render_start(data),
        Page::Version => render_version(data),
        Page::Licenses => render_licenses(),
        Page::Tor => render_tor(data),
        Page::Leak => render_leak(data),
        Page::History => render_history(data),
        Page::Downloads => render_downloads(data),
        Page::Permissions => render_permissions(data),
        Page::Adblock => render_adblock(data),
        Page::Settings => render_settings(data),
        Page::Error => render_error(error),
        Page::NotFound => render_not_found(),
    };
    let current = if page == Page::NotFound || page == Page::Error {
        None
    } else {
        Some(page)
    };
    let title = if page == Page::Error {
        error.reason.title()
    } else {
        page_title(page)
    };
    shell(current, title, &content, data)
}

/// Renders the full HTML document for `page` from `data`.
pub fn render(page: Page, data: &Data) -> String {
    render_page(page, &ErrorInfo::default(), data)
}

/// Renders a page with parsed error details (`Page::Error` uses `error`;
/// every other page ignores it).
pub(crate) fn render_with_error(page: Page, error: &ErrorInfo, data: &Data) -> String {
    render_page(page, error, data)
}

fn tor_chip_label(state: &TorStateView) -> &'static str {
    match state {
        TorStateView::Off => "Desligado",
        TorStateView::Starting { .. } => "Conectando",
        TorStateView::Ready => "Ativo",
        TorStateView::Error(_) => "Erro",
    }
}

fn render_start(data: &Data) -> String {
    let mut out = String::new();
    out.push_str("<section class=\"hero\">\n");
    out.push_str("<h1 class=\"hero-brand\">oni</h1>\n");
    out.push_str("<p class=\"tagline\">Navegador com Tor sob demanda</p>\n");
    out.push_str("<form id=\"search-form\" class=\"search\" role=\"search\">\n");
    out.push_str("<input id=\"q\" type=\"text\" name=\"q\" autocomplete=\"off\" spellcheck=\"false\" aria-label=\"Pesquisar ou digitar endereço\" placeholder=\"Pesquisar ou digitar endereço\">\n");
    out.push_str("<button type=\"submit\" class=\"btn\">Pesquisar</button>\n");
    out.push_str("</form>\n");

    out.push_str("<div class=\"chips\" aria-label=\"Estado das proteções\">\n");
    let (chip_class, chip_text) = match &data.tor_state {
        TorStateView::Off => ("chip", "Tor: Desligado".to_string()),
        TorStateView::Starting { percent } => (
            "chip chip-warn",
            format!("Tor: {} {}%", tor_chip_label(&data.tor_state), percent),
        ),
        TorStateView::Ready => ("chip chip-ok", "Tor: Ativo".to_string()),
        TorStateView::Error(_) => ("chip chip-err", "Tor: Erro".to_string()),
    };
    out.push_str(&format!(
        "<span class=\"{chip_class}\">{}</span>\n",
        escape(&chip_text)
    ));
    if data.proxy_port.is_some() {
        out.push_str("<span class=\"chip chip-ok\">Proxy local ativo</span>\n");
    }
    if data.disable_quic {
        out.push_str("<span class=\"chip chip-ok\">QUIC bloqueado</span>\n");
    }
    if data.disable_webrtc {
        out.push_str("<span class=\"chip chip-ok\">WebRTC restrito</span>\n");
    }
    if data.deny_device_permissions {
        out.push_str("<span class=\"chip chip-ok\">Permissões de dispositivo negadas</span>\n");
    }
    if data.https_only {
        out.push_str("<span class=\"chip chip-ok\">HTTPS-Only</span>\n");
    }
    if data.block_third_party_cookies {
        out.push_str("<span class=\"chip chip-ok\">Cookies de terceiros bloqueados</span>\n");
    }
    if data.trim_referrer {
        out.push_str("<span class=\"chip chip-ok\">Referer reduzido</span>\n");
    }
    out.push_str("</div>\n");
    out.push_str("</section>\n");

    out.push_str("<h2 class=\"section-title\">Atalhos</h2>\n");
    out.push_str("<div class=\"grid\">\n");
    const SHORTCUTS: [(Page, &str, &str); 8] = [
        (
            Page::Settings,
            "Configurações",
            "Anti-rastreamento, HTTPS-Only, cookies e referer.",
        ),
        (
            Page::History,
            "Histórico",
            "Páginas visitadas nesta máquina.",
        ),
        (
            Page::Downloads,
            "Downloads",
            "Arquivos baixados nesta sessão.",
        ),
        (
            Page::Adblock,
            "Adblock",
            "Bloqueio de anúncios e rastreadores no proxy.",
        ),
        (
            Page::Tor,
            "Motor Tor",
            "Estado do motor e encaminhamento de sites normais.",
        ),
        (
            Page::Leak,
            "Diagnóstico de vazamento",
            "Proxy, DNS, QUIC, WebRTC e permissões.",
        ),
        (
            Page::Version,
            "Versão",
            "Versão do oni e componentes internos.",
        ),
        (
            Page::Licenses,
            "Licenças",
            "Licenças do oni e dos componentes de terceiros.",
        ),
    ];
    for (page, title, desc) in SHORTCUTS {
        out.push_str(&format!(
            "<a class=\"shortcut\" href=\"{}\"><span class=\"shortcut-title\">{}</span><span class=\"shortcut-desc\">{}</span></a>\n",
            crate::page_url(page),
            escape(title),
            escape(desc)
        ));
    }
    out.push_str("</div>\n");

    out.push_str("<h2 class=\"section-title\">Recentes</h2>\n");
    if data.history.is_empty() {
        out.push_str("<div class=\"empty\">Nenhuma página recente.</div>\n");
    } else {
        out.push_str("<div class=\"card\">\n<ul class=\"list\">\n");
        for row in data.history.iter().take(8) {
            out.push_str(&render_history_item(row));
        }
        out.push_str("</ul>\n</div>\n");
    }
    out
}

fn render_history_item(row: &HistoryRow) -> String {
    let title = if row.title.trim().is_empty() {
        friendly_url(&row.url)
    } else {
        row.title.clone()
    };
    let link = external_link(&row.url, &title, "item-title");
    let friendly = escape(&friendly_url(&row.url));
    let filter = escape(
        &format!("{} {} {}", row.title, row.url, friendly_url(&row.url)).to_lowercase(),
    );
    format!(
        "<li data-filter=\"{filter}\">{link}<span class=\"item-meta\">{friendly}<span class=\"sep\">·</span><time data-ms=\"{}\">—</time></span></li>\n",
        row.visited_at_ms
    )
}

fn render_version(data: &Data) -> String {
    let proxy = match data.proxy_port {
        Some(port) => format!("<code>socks5://127.0.0.1:{port}</code>"),
        None => "inativo".to_string(),
    };
    let version = if data.version.trim().is_empty() {
        "desconhecida".to_string()
    } else {
        escape(&data.version)
    };
    let mut out = String::new();
    out.push_str("<h1>Versão</h1>\n");
    out.push_str("<div class=\"card version-card\">\n");
    out.push_str("<p class=\"version-name\">oni</p>\n");
    out.push_str(&format!("<p class=\"version-number\">versão {version}</p>\n"));
    out.push_str("<p class=\"lead\">navegador com Tor sob demanda</p>\n");
    out.push_str("</div>\n");
    out.push_str("<div class=\"card\">\n<table class=\"table\">\n<tbody>\n");
    out.push_str("<tr><th scope=\"row\">Motor de renderização</th><td>WebView2 (Chromium) — runtime do sistema</td></tr>\n");
    out.push_str("<tr><th scope=\"row\">Motor Tor</th><td>Arti 0.49 embutido (sob demanda)</td></tr>\n");
    out.push_str(&format!(
        "<tr><th scope=\"row\">Proxy local</th><td>{proxy}</td></tr>\n"
    ));
    out.push_str("<tr><th scope=\"row\">Componentes internos</th><td>oni-policy, oni-store, oni-config, oni-about, oni-netd, oni-adblock</td></tr>\n");
    out.push_str(&format!(
        "<tr><th scope=\"row\">Licenciamento</th><td>código fechado; componentes de terceiros em {}</td></tr>\n",
        internal_link(Page::Licenses, "Licenças", "")
    ));
    out.push_str("</tbody>\n</table>\n</div>\n");
    out
}

fn render_licenses() -> String {
    const LICENSES: [(&str, &str, &str, Option<&str>); 6] = [
        (
            "oni",
            "Proprietário — código fechado, todos os direitos reservados.",
            "O navegador oni, sua interface e seus componentes internos não são distribuídos sob licença aberta.",
            None,
        ),
        (
            "Rust standard library",
            "MIT OR Apache-2.0",
            "Biblioteca padrão da linguagem Rust, usada por todos os componentes do oni.",
            Some("https://github.com/rust-lang/rust"),
        ),
        (
            "tao",
            "MIT OR Apache-2.0",
            "Camada de janelas e loop de eventos usada pela interface nativa.",
            Some("https://github.com/tauri-apps/tao"),
        ),
        (
            "wry",
            "Apache-2.0 OR MIT",
            "Integração com o WebView2 (Chromium) usada para exibir as páginas.",
            Some("https://github.com/tauri-apps/wry"),
        ),
        (
            "Arti e crates Tor",
            "MIT OR Apache-2.0",
            "Cliente Tor embutido, iniciado sob demanda para conexões .onion.",
            Some("https://gitlab.torproject.org/tpo/core/arti"),
        ),
        (
            "WebView2 Runtime",
            "Microsoft — sujeito aos termos do próprio runtime",
            "Runtime do Microsoft Edge WebView2 instalado no sistema; o oni não o redistribui.",
            Some("https://developer.microsoft.com/microsoft-edge/webview2/"),
        ),
    ];

    let mut out = String::new();
    out.push_str("<div class=\"licenses\">\n");
    out.push_str("<h1>Licenças</h1>\n");
    out.push_str("<p class=\"lead\">O oni é um navegador de código fechado e usa bibliotecas de terceiros com licenças abertas. Os textos abaixo resumem cada componente e sua licença; os termos completos valem como publicados por cada projeto.</p>\n");
    for (name, license, description, link) in LICENSES {
        out.push_str("<section class=\"card\">\n");
        out.push_str(&format!("<h2>{}</h2>\n", escape(name)));
        out.push_str(&format!(
            "<p class=\"license-meta\">{}</p>\n",
            escape(license)
        ));
        out.push_str(&format!("<p>{}</p>\n", escape(description)));
        if let Some(url) = link {
            out.push_str(&format!(
                "<p class=\"small\">{} </p>\n",
                external_link(url, "Ver o projeto e a licença", "")
            ));
        }
        out.push_str("</section>\n");
    }
    out.push_str("</div>\n");
    out
}

fn render_tor(data: &Data) -> String {
    let mut out = String::new();
    out.push_str("<h1>Motor Tor</h1>\n");
    out.push_str("<p class=\"lead\">O motor Tor sobe sob demanda para endereços <code>.onion</code>. Sites normais vão direto pela sua conexão por padrão.</p>\n");

    out.push_str("<div class=\"card\">\n");
    out.push_str("<div class=\"spread\">\n<div>\n");
    match &data.tor_state {
        TorStateView::Off => {
            out.push_str("<span class=\"badge\">Desligado</span>\n");
        }
        TorStateView::Starting { percent } => {
            let pct = (*percent).min(100);
            out.push_str(&format!(
                "<span class=\"badge badge-busy\">Iniciando {}%</span>\n",
                escape(&percent.to_string())
            ));
            out.push_str(&format!(
                "<div class=\"progress\" role=\"progressbar\" aria-label=\"Progresso de conexão ao Tor\" aria-valuemin=\"0\" aria-valuemax=\"100\" aria-valuenow=\"{pct}\"><span style=\"width:{pct}%\"></span></div>\n"
            ));
        }
        TorStateView::Ready => {
            out.push_str("<span class=\"badge badge-ok\">Ativo</span>\n");
        }
        TorStateView::Error(message) => {
            out.push_str("<span class=\"badge badge-err\">Erro</span>\n");
            out.push_str(&format!(
                "<div class=\"error-box\" role=\"alert\">{}</div>\n",
                escape(message)
            ));
        }
    }
    out.push_str("</div>\n<div class=\"row\">\n");
    match &data.tor_state {
        TorStateView::Off | TorStateView::Error(_) => {
            out.push_str("<button type=\"button\" class=\"btn\" data-oni-action=\"torStart\">Ligar motor Tor</button>\n");
        }
        TorStateView::Starting { percent } => {
            out.push_str(&format!(
                "<span class=\"muted\">Conectando ao Tor… {}%</span>\n",
                escape(&percent.to_string())
            ));
            out.push_str("<button type=\"button\" class=\"btn btn-ghost\" data-oni-action=\"torStop\">Cancelar</button>\n");
        }
        TorStateView::Ready => {
            out.push_str("<button type=\"button\" class=\"btn btn-ghost\" data-oni-action=\"torStop\">Desligar motor Tor</button>\n");
        }
    }
    out.push_str("</div>\n</div>\n</div>\n");

    if data.route_clearnet_via_tor && data.tor_state != TorStateView::Ready {
        out.push_str("<div class=\"card\">\n<div class=\"warn-box\" role=\"status\"><strong>Sites normais bloqueados.</strong> Com “tudo pelo Tor” ligado, sites normais estão bloqueados até o motor Tor ficar ativo.</div>\n</div>\n");
    }

    out.push_str("<div class=\"card\">\n");
    let checked = if data.route_clearnet_via_tor {
        " checked"
    } else {
        ""
    };
    out.push_str(&format!(
        "<label class=\"check\" for=\"route-all\"><input type=\"checkbox\" id=\"route-all\"{checked}><span>Encaminhar também sites normais pelo Tor (tudo pelo Tor)</span></label>\n"
    ));
    out.push_str("<p class=\"small muted\">Modo fail-closed: com esta opção ligada e o motor desligado ou iniciando, sites normais são recusados em vez de vazar pela sua conexão direta.</p>\n");
    out.push_str("</div>\n");

    out.push_str(&format!(
        "<p class=\"small\">{} para ver o que muda no seu tráfego.</p>\n",
        internal_link(Page::Leak, "Abrir o diagnóstico de vazamento", "")
    ));
    out
}

fn render_leak(data: &Data) -> String {
    let proxy = match data.proxy_port {
        Some(port) => format!("<code>socks5://127.0.0.1:{port}</code> ativo"),
        None => "inativo".to_string(),
    };
    let tor_row = match &data.tor_state {
        TorStateView::Off => "<span class=\"badge\">Desligado</span>".to_string(),
        TorStateView::Starting { percent } => format!(
            "<span class=\"badge badge-busy\">Iniciando {}%</span>",
            escape(&percent.to_string())
        ),
        TorStateView::Ready => "<span class=\"badge badge-ok\">Ativo</span>".to_string(),
        TorStateView::Error(message) => format!(
            "<span class=\"badge badge-err\">Erro</span><div class=\"error-box\" role=\"alert\">{}</div>",
            escape(message)
        ),
    };
    let clearnet_dns = if data.route_clearnet_via_tor {
        "Resolvido dentro da rede Tor (sem DNS local)"
    } else {
        "Resolvedor do sistema (conexão direta — não usa Tor)"
    };
    let quic = if data.disable_quic {
        "Desativado"
    } else {
        "Ativo"
    };
    let webrtc = if data.disable_webrtc {
        "UDP fora do proxy bloqueado"
    } else {
        "Não restrito"
    };
    let permissions = if data.deny_device_permissions {
        "Negadas por padrão"
    } else {
        "Padrão do WebView2"
    };

    let mut out = String::new();
    out.push_str("<h1>Diagnóstico de vazamento</h1>\n");
    out.push_str("<p class=\"lead\">O que o oni faz com o seu tráfego agora, sem teste externo.</p>\n");
    out.push_str("<div class=\"card\">\n<table class=\"table\">\n<tbody>\n");
    let rows: [(&str, String); 8] = [
        ("Proxy local", proxy),
        ("Estado do Tor", tor_row),
        (
            "DNS de .onion",
            "Nunca resolvido localmente — o proxy só encaminha .onion pelo Tor ou recusa".to_string(),
        ),
        ("DNS de sites normais", clearnet_dns.to_string()),
        ("QUIC", quic.to_string()),
        ("WebRTC", webrtc.to_string()),
        ("Permissões de dispositivo", permissions.to_string()),
        (
            "Teste externo",
            external_link("https://check.torproject.org/", "https://check.torproject.org/", ""),
        ),
    ];
    for (label, value) in rows {
        out.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td>{}</td></tr>\n",
            escape(label),
            value
        ));
    }
    out.push_str("</tbody>\n</table>\n</div>\n");
    out.push_str("<p class=\"small muted\">O teste externo só mostra Tor se 'tudo pelo Tor' estiver ligado e o motor ativo; com o padrão (sites normais diretos), o .onion vai pelo Tor mas o clearnet continua saindo pela sua conexão.</p>\n");
    out
}

fn render_history(data: &Data) -> String {
    let count = data.history.len();
    let count_label = if count == 1 {
        "1 item".to_string()
    } else {
        format!("{count} itens")
    };
    let mut out = String::new();
    out.push_str("<div class=\"spread\">\n<div>\n<h1>Histórico</h1>\n");
    out.push_str(&format!(
        "<p class=\"muted\">{}</p>\n",
        escape(&count_label)
    ));
    out.push_str("</div>\n");
    let disabled = if count == 0 { " disabled" } else { "" };
    out.push_str(&format!(
        "<button type=\"button\" id=\"clear-history\" class=\"btn btn-danger\" data-label=\"Limpar histórico\" aria-pressed=\"false\"{disabled}>Limpar histórico</button>\n"
    ));
    out.push_str("</div>\n");

    if data.history.is_empty() {
        out.push_str("<div class=\"empty\">Nenhuma página no histórico.</div>\n");
    } else {
        out.push_str("<div class=\"filter-row\">\n");
        out.push_str("<input id=\"history-filter\" class=\"filter-input\" type=\"search\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"Filtrar por título ou endereço\" aria-label=\"Filtrar histórico\">\n");
        out.push_str("</div>\n");
        out.push_str("<div class=\"card\" style=\"margin-top:14px\">\n<ul class=\"list\" id=\"history-list\">\n");
        for row in &data.history {
            out.push_str(&render_history_item(row));
        }
        out.push_str("</ul>\n</div>\n");
        out.push_str("<div id=\"history-no-match\" class=\"empty\" hidden>Nenhum item corresponde ao filtro.</div>\n");
    }
    out
}

pub(crate) const PERMISSION_KINDS: [(&str, &str); 8] = [
    ("microfone", "Microfone"),
    ("camera", "Câmera"),
    ("localizacao", "Localização"),
    ("notificacoes", "Notificações"),
    ("area_de_transferencia", "Área de transferência"),
    ("downloads_automaticos", "Downloads automáticos"),
    ("arquivos", "Arquivos"),
    ("outros", "Outros"),
];

fn permission_kind_label(kind: &str) -> String {
    for (key, label) in PERMISSION_KINDS {
        if key == kind {
            return label.to_string();
        }
    }
    kind.to_string()
}

fn render_permissions(data: &Data) -> String {
    let count = data.permissions.len();
    let count_label = if count == 1 {
        "1 regra".to_string()
    } else {
        format!("{count} regras")
    };
    let mut out = String::new();
    out.push_str("<h1>Permissões de site</h1>\n");
    out.push_str("<p class=\"lead\">Regras por site para microfone, câmera, localização e outras permissões. Sem regra salva, vale o padrão do navegador (permissões de dispositivo negadas, quando ativado).</p>\n");

    out.push_str("<div class=\"card\">\n<h2>Adicionar regra</h2>\n");
    out.push_str("<form id=\"perm-form\" class=\"perm-form\">\n");
    out.push_str("<input id=\"perm-host\" type=\"text\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"exemplo.com\" aria-label=\"Site\" required>\n");
    out.push_str("<select id=\"perm-kind\" aria-label=\"Permissão\">\n");
    for (key, label) in PERMISSION_KINDS {
        out.push_str(&format!(
            "<option value=\"{}\">{}</option>\n",
            escape(key),
            escape(label)
        ));
    }
    out.push_str("</select>\n");
    out.push_str("<select id=\"perm-allowed\" aria-label=\"Decisão\">\n<option value=\"allow\">Permitir</option>\n<option value=\"deny\">Negar</option>\n</select>\n");
    out.push_str("<button type=\"submit\" class=\"btn\">Salvar regra</button>\n");
    out.push_str("</form>\n</div>\n");

    out.push_str(&format!(
        "<h2 class=\"section-title\">{}</h2>\n",
        escape(&count_label)
    ));
    if data.permissions.is_empty() {
        out.push_str("<div class=\"empty\">Nenhuma regra de permissão salva.</div>\n");
        return out;
    }
    out.push_str("<div class=\"card\">\n<ul class=\"list\">\n");
    for row in &data.permissions {
        let (badge_class, badge_label) = if row.allowed {
            ("badge badge-ok", "Permitido")
        } else {
            ("badge badge-err", "Negado")
        };
        out.push_str("<li>\n<div class=\"spread\">\n<div>\n");
        out.push_str(&format!(
            "<span class=\"item-title\">{}</span>\n",
            escape(&row.host)
        ));
        out.push_str(&format!(
            "<span class=\"item-meta\">{} <span class=\"{}\">{}</span></span>\n",
            escape(&permission_kind_label(&row.kind)),
            badge_class,
            badge_label
        ));
        out.push_str("</div>\n");
        out.push_str(&format!(
            "<button type=\"button\" class=\"btn btn-ghost\" data-perm-remove data-host=\"{}\" data-kind=\"{}\">Remover</button>\n",
            escape(&row.host),
            escape(&row.kind)
        ));
        out.push_str("</div>\n</li>\n");
    }
    out.push_str("</ul>\n</div>\n");
    out
}

fn render_adblock(data: &Data) -> String {
    let mut out = String::new();
    out.push_str("<h1>Adblock</h1>\n");
    out.push_str("<p class=\"lead\">Bloqueio de anúncios e rastreadores na camada de rede, dentro do proxy local. Em HTTPS o bloqueio é pelo host da conexão; em HTTP em texto claro também vale por caminho.</p>\n");

    // Estado + controles
    out.push_str("<div class=\"card\">\n");
    out.push_str("<div class=\"spread\">\n<div>\n");
    if data.adblock_enabled {
        out.push_str("<span class=\"badge badge-ok\">Ativo</span>\n");
    } else {
        out.push_str("<span class=\"badge\">Desligado</span>\n");
    }
    if let Some(err) = &data.adblock_last_error {
        out.push_str(&format!(
            "<div class=\"error-box\" role=\"alert\">{}</div>\n",
            escape(err)
        ));
    }
    if let Some(status) = &data.adblock_update_status {
        let (cls, label) = match data.adblock_update_ok {
            Some(true) => ("badge badge-ok", "Atualização"),
            Some(false) => ("badge badge-err", "Atualização"),
            None => ("badge", "Atualização"),
        };
        out.push_str(&format!(
            "<p class=\"small\" style=\"margin-top:10px\"><span class=\"{}\">{}</span> {}</p>\n",
            cls,
            escape(label),
            escape(status)
        ));
    }
    out.push_str("</div>\n<div class=\"row\">\n");
    out.push_str("<button type=\"button\" class=\"btn\" data-oni-action=\"adblockUpdate\">Atualizar listas via Tor</button>\n");
    out.push_str("<button type=\"button\" class=\"btn btn-ghost\" data-oni-action=\"adblockReset\">Zerar contador</button>\n");
    out.push_str("</div>\n</div>\n");
    let checked = if data.adblock_enabled { " checked" } else { "" };
    out.push_str(&format!(
        "<label class=\"check\" for=\"adblock-toggle\" style=\"margin-top:14px\"><input type=\"checkbox\" id=\"adblock-toggle\"{checked}><span>Ativar bloqueio de anúncios e rastreadores</span></label>\n"
    ));
    out.push_str("<p class=\"small muted\" style=\"margin-top:8px\">As listas baixam pelo motor Tor (sob demanda) e ficam em cache local. Sem Tor, as listas já salvas e a lista embutida continuam valendo.</p>\n");
    out.push_str("</div>\n");

    // Contadores
    let stats = &data.adblock_stats;
    out.push_str("<div class=\"stat-grid\">\n");
    let counters: [(&str, String); 5] = [
        ("Bloqueados", stats.blocked_total.to_string()),
        ("Exceções", stats.allowed_exceptions.to_string()),
        ("Regras carregadas", stats.rules_total.to_string()),
        ("Cosméticos ignorados", stats.cosmetic_skipped.to_string()),
        ("Inválidos ignorados", stats.invalid_skipped.to_string()),
    ];
    for (label, value) in counters {
        out.push_str(&format!(
            "<div class=\"stat\"><span class=\"stat-value\">{}</span><span class=\"stat-label\">{}</span></div>\n",
            escape(&value),
            escape(label)
        ));
    }
    out.push_str("</div>\n");

    // Último bloqueio
    out.push_str("<div class=\"card\">\n<h2>Último bloqueio</h2>\n");
    match &stats.last_blocked {
        Some(last) => {
            out.push_str(&format!(
                "<p class=\"plain\"><code>{}</code></p>\n",
                escape(&last.url)
            ));
            out.push_str(&format!(
                "<p class=\"small muted\">Regra: <code>{}</code> · <time data-ms=\"{}\">—</time></p>\n",
                escape(&last.rule),
                last.at_ms
            ));
        }
        None => out.push_str("<p class=\"muted\">Nenhuma requisição bloqueada ainda.</p>\n"),
    }
    out.push_str("</div>\n");

    // Por host
    out.push_str("<h2 class=\"section-title\">Bloqueios por host</h2>\n");
    if stats.by_host.is_empty() {
        out.push_str("<div class=\"empty\">Nenhum bloqueio registrado.</div>\n");
    } else {
        out.push_str("<div class=\"card\" style=\"padding:8px 14px\">\n<table class=\"table\">\n<thead><tr><th scope=\"col\">Host</th><th scope=\"col\" class=\"count-cell\">Bloqueios</th></tr></thead>\n<tbody>\n");
        for row in stats.by_host.iter().take(100) {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"count-cell\">{}</td></tr>\n",
                escape(&row.host),
                row.blocked
            ));
        }
        out.push_str("</tbody>\n</table>\n</div>\n");
    }

    // Allowlist
    out.push_str("<h2 class=\"section-title\">Allowlist por site</h2>\n");
    out.push_str("<div class=\"card\">\n");
    out.push_str("<form id=\"adblock-allow-form\" class=\"perm-form\">\n");
    out.push_str("<input id=\"adblock-allow-host\" type=\"text\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"exemplo.com\" aria-label=\"Site a liberar\" required>\n");
    out.push_str("<button type=\"submit\" class=\"btn\">Liberar site</button>\n");
    out.push_str("</form>\n");
    out.push_str("<p class=\"small muted\" style=\"margin-top:10px\">Sites na allowlist, incluindo subdomínios, não são bloqueados.</p>\n");
    out.push_str("</div>\n");
    if data.adblock_allowlist.is_empty() {
        out.push_str("<div class=\"empty\">Nenhum site na allowlist.</div>\n");
    } else {
        out.push_str("<div class=\"card\">\n<ul class=\"list\">\n");
        for host in &data.adblock_allowlist {
            out.push_str("<li>\n<div class=\"spread\">\n");
            out.push_str(&format!(
                "<span class=\"item-title\">{}</span>\n",
                escape(host)
            ));
            out.push_str(&format!(
                "<button type=\"button\" class=\"btn btn-ghost\" data-adblock-remove data-host=\"{}\">Remover</button>\n",
                escape(host)
            ));
            out.push_str("</div>\n</li>\n");
        }
        out.push_str("</ul>\n</div>\n");
    }

    // Fontes de listas
    out.push_str("<h2 class=\"section-title\">Listas de filtros</h2>\n");
    if data.adblock_sources.is_empty() {
        out.push_str("<div class=\"empty\">Store de listas indisponível.</div>\n");
    } else {
        out.push_str("<div class=\"card\">\n<ul class=\"list\">\n");
        for src in &data.adblock_sources {
            let checked = if src.enabled { " checked" } else { "" };
            out.push_str("<li>\n");
            out.push_str(&format!(
                "<label class=\"check\" for=\"src-{}\"><input type=\"checkbox\" id=\"src-{}\" data-adblock-source data-id=\"{}\"{checked}><span class=\"item-title\">{}</span></label>\n",
                escape(&src.id),
                escape(&src.id),
                escape(&src.id),
                escape(&src.name)
            ));
            out.push_str(&format!(
                "<span class=\"item-meta\"><code>{}</code></span>\n",
                escape(&src.url)
            ));
            out.push_str("<span class=\"item-meta\">Atualizada: ");
            match src.last_updated_ms {
                Some(ms) => out.push_str(&format!("<time data-ms=\"{ms}\">—</time>")),
                None => out.push_str("nunca"),
            }
            out.push_str(" · status: ");
            match &src.last_status {
                Some(status) => out.push_str(&format!("<code>{}</code>", escape(status))),
                None => out.push_str("—"),
            }
            out.push_str("</span>\n");
            out.push_str("</li>\n");
        }
        out.push_str("</ul>\n</div>\n");
    }
    out
}

fn render_settings(data: &Data) -> String {
    fn row(
        id: &str,
        action: &str,
        title: &str,
        desc: &str,
        checked: bool,
        note: Option<&str>,
    ) -> String {
        let checked = if checked { " checked" } else { "" };
        let note = match note {
            Some(note) => format!(" <span class=\"muted\">({note})</span>"),
            None => String::new(),
        };
        format!(
            "<li>\n<label class=\"check\" for=\"{id}\"><input type=\"checkbox\" id=\"{id}\" data-privacy-action=\"{action}\"{checked}><span class=\"item-title\">{title}</span></label>\n<span class=\"item-meta\">{desc}{note}</span>\n</li>\n",
            id = escape(id),
            action = escape(action),
            title = escape(title),
            desc = escape(desc),
            note = note,
            checked = checked
        )
    }

    let mut out = String::new();
    out.push_str("<h1>Configurações</h1>\n");
    out.push_str("<p class=\"lead\">Proteções aplicadas pelo oni neste navegador. Alterações valem na hora quando possível e ficam gravadas em <code>config.json</code>.</p>\n");

    out.push_str("<div class=\"card\">\n<h2>Anti-rastreamento</h2>\n<ul class=\"list\">\n");
    out.push_str(&row(
        "https-only",
        "setHttpsOnly",
        "HTTPS-Only",
        "O proxy redireciona pedidos HTTP puro (porta 80) para HTTPS.",
        data.https_only,
        None,
    ));
    out.push_str(&row(
        "block-third-party-cookies",
        "setBlockThirdPartyCookies",
        "Bloquear cookies de terceiros",
        "Cookies só são aceitos no domínio que está sendo visitado.",
        data.block_third_party_cookies,
        Some("aplica ao reiniciar"),
    ));
    out.push_str(&row(
        "trim-referrer",
        "setTrimReferrer",
        "Reduzir Referer",
        "Envia apenas a origem (esquema + host) no cabeçalho Referer.",
        data.trim_referrer,
        None,
    ));
    out.push_str("</ul>\n</div>\n");

    out.push_str("<div class=\"card\">\n<h2>Rede e dispositivos</h2>\n<ul class=\"list\">\n");
    out.push_str(&row(
        "disable-quic",
        "setDisableQuic",
        "Desabilitar QUIC/HTTP3",
        "Mantém o tráfego no proxy SOCKS/TCP, sem UDP direto.",
        data.disable_quic,
        Some("aplica ao reiniciar"),
    ));
    out.push_str(&row(
        "disable-webrtc",
        "setDisableWebrtc",
        "Desabilitar WebRTC",
        "Impede envio de UDP fora do proxy e vazamento de IP local.",
        data.disable_webrtc,
        Some("aplica ao reiniciar"),
    ));
    out.push_str(&row(
        "deny-device-permissions",
        "setDenyDevicePermissions",
        "Negar permissões de dispositivo",
        "Câmera, microfone e localização são negados por padrão.",
        data.deny_device_permissions,
        Some("aplica ao reiniciar"),
    ));
    out.push_str("</ul>\n</div>\n");

    out.push_str("<div class=\"card\">\n<h2>Dados locais</h2>\n");
    out.push_str(&format!(
        "<p class=\"small muted\" id=\"data-summary\">Achados no vault: <strong>{}</strong> · <strong style=\"color:#f87171\">{}</strong> CRITICO</p>\n",
        data.findings_total, data.findings_critico
    ));
    if let Some(status) = &data.data_status {
        let color = match data.data_ok {
            Some(true) => "#5eead4",
            _ => "#f87171",
        };
        out.push_str(&format!(
            "<p class=\"small\" id=\"data-status\" role=\"status\" style=\"color:{}\">{}</p>\n",
            color,
            escape(status)
        ));
    }
    out.push_str("<h3>Retenção</h3>\n");
    out.push_str("<form id=\"retention-form\" class=\"perm-form\" style=\"margin-top:10px\">\n");
    out.push_str(&format!(
        "<label class=\"small muted\" for=\"retention-history\">Histórico (dias)</label>\n<input id=\"retention-history\" type=\"number\" min=\"0\" max=\"36500\" step=\"1\" inputmode=\"numeric\" aria-label=\"Dias de retenção do histórico\" value=\"{}\">\n",
        data.retention_history_days
    ));
    out.push_str(&format!(
        "<label class=\"small muted\" for=\"retention-captures\">Capturas (dias)</label>\n<input id=\"retention-captures\" type=\"number\" min=\"0\" max=\"36500\" step=\"1\" inputmode=\"numeric\" aria-label=\"Dias de retenção de capturas\" value=\"{}\">\n",
        data.retention_captures_days
    ));
    out.push_str(&format!(
        "<label class=\"small muted\" for=\"retention-reports\">Relatórios Normal (dias)</label>\n<input id=\"retention-reports\" type=\"number\" min=\"0\" max=\"36500\" step=\"1\" inputmode=\"numeric\" aria-label=\"Dias de retenção de relatórios Normal\" value=\"{}\">\n",
        data.retention_reports_days
    ));
    out.push_str("<button type=\"submit\" class=\"btn\">Salvar retenção</button>\n</form>\n");
    out.push_str("<p class=\"small muted\">0 = nunca apaga. Achados CRITICO não são apagados por retenção automática; apenas por ação manual com confirmação.</p>\n");

    out.push_str("<h3>Exportação de relatórios</h3>\n");
    out.push_str("<div class=\"row\" style=\"margin-top:10px\">\n");
    out.push_str("<button type=\"button\" class=\"btn\" data-data-action=\"exportReports\">Exportar relatórios (JSON + HTML)</button>\n");
    out.push_str("</div>\n<p class=\"small muted\">Grava cada relatório em <code>exports/</code> mantendo o rótulo e a severidade; CRITICO sai em destaque.</p>\n");

    out.push_str("<h3 style=\"margin-top:18px\">Backup criptografado</h3>\n");
    let backup_line = if data.backup_exists {
        format!(
            "criado ({} bytes em backups/oni-backup.oni)",
            data.backup_size_bytes
        )
    } else {
        "nenhum backup criado ainda".to_string()
    };
    out.push_str(&format!(
        "<p class=\"small muted\">Estado do backup: {}. Restaurável em outra instalação com a senha correta.</p>\n",
        escape(&backup_line)
    ));
    out.push_str("<form id=\"backup-form\" class=\"perm-form\" style=\"margin-top:10px\">\n");
    out.push_str("<input id=\"backup-password\" type=\"password\" minlength=\"8\" maxlength=\"128\" autocomplete=\"new-password\" spellcheck=\"false\" placeholder=\"Senha do backup (8 a 128 caracteres)\" aria-label=\"Senha do backup\">\n");
    out.push_str("<button type=\"submit\" class=\"btn\">Criar backup</button>\n");
    out.push_str("<button type=\"button\" id=\"restore-backup\" class=\"btn btn-ghost\">Restaurar backup</button>\n");
    out.push_str("</form>\n");

    out.push_str("<h3 style=\"margin-top:18px\">Wipe</h3>\n");
    out.push_str("<p class=\"small muted\">Remove configurações, histórico, permissões, vault e achados (inclusive CRITICO) desta instalação. O backup criptografado em <code>backups/</code> é preservado.</p>\n");
    out.push_str("<button type=\"button\" id=\"wipe-data\" class=\"btn btn-danger\" data-label=\"Apagar dados do perfil e vault\" aria-pressed=\"false\">Apagar dados do perfil e vault</button>\n");
    out.push_str("</div>\n");

    out.push_str("<p class=\"small muted\">Listas de bloqueio em ");
    out.push_str(&internal_link(Page::Adblock, "Adblock", ""));
    out.push_str(" · diagnóstico em ");
    out.push_str(&internal_link(Page::Leak, "Diagnóstico", ""));
    out.push_str(".</p>\n");
    out
}

fn render_error(error: &ErrorInfo) -> String {
    let mut out = String::new();
    out.push_str("<section class=\"notfound errorpage\">\n");
    match error.code {
        Some(code) => out.push_str(&format!("<p class=\"code\">{code}</p>\n")),
        None => out.push_str("<p class=\"code\">!</p>\n"),
    }
    out.push_str(&format!("<h1>{}</h1>\n", escape(error.reason.title())));
    out.push_str(&format!(
        "<p class=\"lead\">{}</p>\n",
        escape(error.reason.description())
    ));
    if let Some(url) = &error.display_url {
        out.push_str(&format!(
            "<p class=\"small muted\"><code>{}</code></p>\n",
            escape(url)
        ));
    }
    out.push_str("<div class=\"row\" style=\"justify-content:center\">\n");
    if let Some(target) = &error.target {
        out.push_str(&external_link(target, "Tentar novamente", "btn"));
    }
    out.push_str(&internal_link(Page::Start, "Ir para o Início", "btn btn-ghost"));
    out.push_str("</div>\n</section>\n");
    out
}

fn render_downloads(data: &Data) -> String {
    let mut out = String::new();
    out.push_str("<h1>Downloads</h1>\n");
    if data.downloads.is_empty() {
        out.push_str("<div class=\"empty\">Nenhum download registrado nesta sessão.</div>\n");
        return out;
    }
    out.push_str("<div class=\"card\">\n<ul class=\"list\">\n");
    for row in &data.downloads {
        out.push_str("<li>\n");
        out.push_str(&format!(
            "<span class=\"item-title\">{}</span>\n",
            escape(&row.filename)
        ));
        out.push_str("<span class=\"item-meta\">");
        out.push_str(&external_link(&row.url, &friendly_url(&row.url), ""));
        out.push_str("<span class=\"sep\">·</span>");
        out.push_str(&escape(&row.state));
        if let Some(path) = &row.path {
            out.push_str("<span class=\"sep\">·</span>");
            out.push_str(&format!("<code>{}</code>", escape(path)));
        }
        out.push_str("</span>\n");
        out.push_str("</li>\n");
    }
    out.push_str("</ul>\n</div>\n");
    out
}

fn render_not_found() -> String {
    let mut out = String::new();
    out.push_str("<section class=\"notfound\">\n");
    out.push_str("<p class=\"code\">404</p>\n");
    out.push_str("<h1>Página interna não encontrada</h1>\n");
    out.push_str("<p class=\"lead\">O endereço oni:// solicitado não existe.</p>\n");
    out.push_str("<div class=\"row\" style=\"justify-content:center\">\n");
    out.push_str(&internal_link(Page::Start, "Ir para o Início", "btn"));
    out.push_str(&format!(
        "{}",
        internal_link(Page::Version, "Ver a versão", "btn btn-ghost")
    ));
    out.push_str("</div>\n</section>\n");
    out
}
