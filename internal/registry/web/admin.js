// Selfnet registry admin: every action is signed with the admin key in
// this browser; the registry accepts only keys listed in admins.txt.
"use strict";
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const b64url2b64 = (s) => s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
const PKCS8 = unhex("302e020100300506032b657004220420");
const STORE = "selfnet.adminkey";
let key = null;
let all = [];

function msg(text, bad) { $("msg").textContent = text; $("msg").className = bad ? "err" : ""; }
function el(tag, props = {}, ...kids) { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; }
const when = (t) => (t && !t.startsWith("0001") ? new Date(t).toLocaleString() : "");
const day = (t) => (t && !t.startsWith("0001") ? t.slice(0, 10) : "");

async function fromSeed(seedHex) {
  const seed = unhex(seedHex.trim());
  if (seed.length !== 32) throw new Error("that doesn't look like an admin.key");
  const der = new Uint8Array(48); der.set(PKCS8); der.set(seed, 16);
  const priv = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  return { priv, pub: b64url2b64(jwk.x), seed: hex(seed) };
}

async function admin(action, name = "", note = "") {
  const ts = Math.floor(Date.now() / 1000);
  const nh = hex(await crypto.subtle.digest("SHA-256", enc.encode(note)));
  const m = `selfnet-admin/1\n${action}\n${name}\n${ts}\n${nh}`;
  const sig = b64(await crypto.subtle.sign("Ed25519", key.priv, enc.encode(m)));
  const r = await fetch("/v1/admin", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, name, note, pubkey: key.pub, ts, sig }) });
  if (r.status === 404) { const e = new Error("This admin key isn't allowed any more."); e.code = 404; throw e; }
  const j = await r.json();
  if (j.error) { const e = new Error(j.error); e.code = r.status; throw e; }
  return j;
}

const kindLabel = { static: "site", dynamic: "app", "wants-dynamic": "wants to run an app", ending: "ending" };
const tag = (k) => el("span", { className: "tag " + k, textContent: kindLabel[k] || k });

function waitingCard(d) {
  const note = el("input", { name: d.name, placeholder: "Reason (shown to the owner, optional)", maxLength: 300 });
  const act = (a) => async () => {
    if (a === "reject" && !note.value.trim() && !confirm("Reject " + d.name + " without a reason?")) return;
    try { const r = await admin(a, d.name, note.value.trim()); msg(r.ok); refresh(); }
    catch (e) { msg(e.message, true); }
  };
  const title = el("h3", {}, d.kind === "ending" ? "." + d.name : d.name, " ", tag(d.kind));
  const what = d.kind === "ending" ? "A new ending: once approved, anyone can request names under it."
    : d.kind === "wants-dynamic" ? (d.status === "active" ? "An existing site asking to run an app instead of files." : "A new site that will run an app. Read what it hosts.")
    : "A new site (files only).";
  return el("div", { className: "req" }, title,
    what ? el("p", { className: "muted", textContent: what }) : "",
    el("p", { className: "purpose", textContent: d.purpose || "(no description)" }),
    el("p", { className: "muted small", textContent: `Requested ${when(d.requested)} · owner ${d.owner.slice(0, 12)}…` }),
    el("div", { className: "row" }, note,
      el("button", { textContent: "Approve", onclick: act("approve") }),
      el("button", { className: "danger", textContent: "Reject", onclick: act("reject") })));
}

// This also runs on a timer, so half-typed reasons and the cursor survive.
function drawWaiting(list) {
  const box = $("waiting"), typed = new Map(), f = document.activeElement;
  for (const n of box.querySelectorAll("input")) typed.set(n.name, n.value);
  const at = box.contains(f) && f.tagName === "INPUT" ? [f.name, f.selectionStart, f.selectionEnd] : null;
  box.replaceChildren(...(list.length ? list.map(waitingCard) : [el("p", { className: "muted", textContent: "Nothing waiting. 🎉" })]));
  for (const n of box.querySelectorAll("input")) {
    n.value = typed.get(n.name) || "";
    if (at && at[0] === n.name) { n.focus(); n.setSelectionRange(at[1], at[2]); }
  }
}

function actionsFor(d) {
  const a = [];
  if (d.status === "pending") a.push("approve", "reject");
  if (d.status === "active") { a.push("suspend"); if (d.dynamic || d.dynamic_requested) a.push("static"); }
  if (d.status === "suspended") a.push("restore");
  a.push("delete");
  return a;
}
const actionText = { approve: "Approve", reject: "Reject", suspend: "Suspend (take offline)", restore: "Restore", static: "Files only (no app)", delete: "Delete (frees the name)" };

function row(d) {
  const sel = el("select", {}, el("option", { value: "", textContent: "Action…" }),
    ...actionsFor(d).map((a) => el("option", { value: a, textContent: actionText[a] })));
  sel.onchange = async () => {
    const a = sel.value; sel.value = "";
    if (!a) return;
    let note = "";
    if (["reject", "suspend", "static"].includes(a)) { note = prompt(`Reason for "${actionText[a]}" on ${d.name} (shown to the owner):`, ""); if (note === null) return; }
    if (a === "delete" && !confirm(`Delete ${d.name}? Anyone can claim it again afterwards.`)) return;
    try { const r = await admin(a, d.name, note); msg(r.ok); refresh(); } catch (e) { msg(e.message, true); }
  };
  return el("tr", {},
    el("td", {}, d.kind === "ending" ? "." + d.name : d.name, " ", tag(d.kind)),
    el("td", { className: d.status, textContent: d.status }),
    el("td", { textContent: d.kind === "ending" ? "" : day(d.expires) }),
    el("td", { className: "purpose", textContent: (d.purpose || "") + (d.note ? `  [${d.note}]` : "") }),
    el("td", { className: "muted small", textContent: d.owner.slice(0, 12) + "…" }),
    el("td", {}, sel));
}

function drawAll() {
  const f = $("filter").value.trim().toLowerCase();
  const list = all.filter((d) => !f || (d.name + " " + d.status + " " + d.kind + " " + (d.purpose || "")).toLowerCase().includes(f));
  $("all").replaceChildren(el("tr", {}, ...["Name", "Status", "Expires", "Hosts / note", "Owner", ""].map((h) => el("th", { textContent: h }))), ...list.map(row));
}

// Until an allowed key signs in, the page stays a plain "404 page not
// found", so visitors can't tell an admin page exists.
function unlock() {
  if (!document.querySelector("link[rel=stylesheet]")) {
    document.head.append(el("link", { rel: "stylesheet", href: "/style.css?v=6" }));
    document.title = "Selfnet Admin";
  }
  $("nf").hidden = true; $("app").hidden = false;
}

let drawn = ""; // what is on the page; redrawing the same again would only close open menus
let failed = false; // the last refresh failed, and the message says why

async function refresh() {
  try {
    const r = await admin("list");
    unlock(); $("import").hidden = true; $("panel").hidden = false;
    $("who").textContent = r.admin || key.pub.slice(0, 12) + "…";
    if (failed) { failed = false; msg(""); }
    const now = JSON.stringify([r.waiting, r.all]);
    if (now === drawn) return;
    drawn = now;
    $("count").textContent = r.waiting.length;
    drawWaiting(r.waiting);
    all = r.all; drawAll();
  } catch (e) {
    if (e.code && e.code !== 404) unlock(); // the key was accepted, but the registry has a problem
    if (!$("app").hidden) { failed = true; msg(e.message, true); }
  }
}

function download() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([key.seed + "\n"], { type: "application/octet-stream" }));
  a.download = "admin.key"; a.click();
}

$("loadkey").onchange = async (ev) => {
  try { key = await fromSeed(await ev.target.files[0].text()); localStorage.setItem(STORE, key.seed); refresh(); }
  catch (e) { msg(e.message, true); }
};
$("savekey").onclick = (e) => { e.preventDefault(); download(); };
$("filter").oninput = drawAll;
$("forget").onclick = (e) => {
  e.preventDefault();
  if (!confirm("Sign out? The key is removed from this browser; you'll need your admin.key file or a new link to sign in again.")) return;
  localStorage.removeItem(STORE); location.replace("/");
};

// A sign-in link carries the key after #, which browsers never send to
// the server. Save it, then wipe it from the address bar and history.
async function start() {
  const h = location.hash;
  if (h.startsWith("#key=")) {
    history.replaceState(null, "", "/");
    try {
      // Anyone can send a link: never silently replace a key saved here.
      const k = await fromSeed(h.slice(5)), cur = localStorage.getItem(STORE);
      if (!cur || cur === k.seed || confirm("This link signs in with a different admin key than the one saved in this browser. Replace it? Without a backup (admin.key), the current key is lost.")) {
        localStorage.setItem(STORE, k.seed);
      }
    } catch {}
  } else if (h === "#import") {
    unlock(); $("import").hidden = false;
  }
  const s = localStorage.getItem(STORE);
  if (s) { try { key = await fromSeed(s); } catch { localStorage.removeItem(STORE); } }
  if (key) refresh();
}
window.addEventListener("hashchange", start);
start();
setInterval(() => { if (key && !$("panel").hidden) refresh(); }, 30000);
