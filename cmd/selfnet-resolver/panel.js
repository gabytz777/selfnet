"use strict";
const $ = (id) => document.getElementById(id);
const ago = (t) => { const s = Math.round((Date.now() - Date.parse(t)) / 1000); return s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : Math.round(s / 3600) + " h ago"; };

async function api(path, method = "GET") {
  const r = await fetch(path, { method, headers: { "X-Selfnet": "1" } });
  if (!r.ok) throw new Error(r.status);
  return r.json();
}

function render(s) {
  $("ver").textContent = s.version || "";
  const st = $("state"), t = $("toggle");
  st.className = "state " + (s.enabled ? "on" : "off");
  st.textContent = s.enabled ? "On" : "Paused";
  $("detail").textContent = s.enabled ? "Selfnet sites open in any browser." : "Selfnet names don't resolve. Normal sites are unaffected.";
  t.hidden = false; t.textContent = s.enabled ? "Pause" : "Turn on"; t.className = s.enabled ? "off" : "";
  if (s.last_sync) {
    $("conn").textContent = s.sync_error
      ? `Can't reach the Selfnet relay right now (${s.sync_error}). Last good contact ${ago(s.last_sync)}.`
      : `Connected to the Selfnet relay (last checked ${ago(s.last_sync)}).`;
  } else {
    $("conn").textContent = s.sync_error ? "Can't reach the Selfnet relay: " + s.sync_error : "Connecting…";
  }
  $("update").hidden = !s.update; $("newver").textContent = s.update || "";
  $("endings").replaceChildren(...s.namespaces.map((n) => Object.assign(document.createElement("span"), { className: "tag", textContent: "." + n })));
}

async function refresh() {
  try { render(await api("/status")); }
  catch { $("state").className = "state bad"; $("state").textContent = "Not running"; $("detail").textContent = "The Selfnet service isn't answering."; $("toggle").hidden = true; }
}
$("toggle").onclick = async () => {
  const on = $("state").classList.contains("on");
  render(await api(on ? "/disable" : "/enable", "POST"));
};
refresh(); setInterval(refresh, 5000);
