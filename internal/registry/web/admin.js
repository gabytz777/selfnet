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
  const j = await r.json();
  if (j.error) { const e = new Error(j.error); e.code = r.status; throw e; }
  return j;
}

const kindLabel = { static: "site", dynamic: "app", "wants-dynamic": "wants to run an app", ending: "ending" };
const tag = (k) => el("span", { className: "tag " + k, textContent: kindLabel[k] || k });

function waitingCard(d) {
  const note = el("input", { placeholder: "Reason (shown to the owner, optional)", maxLength: 300 });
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

async function refresh() {
  try {
    const r = await admin("list");
    $("nokey").hidden = true; $("notyet").hidden = true; $("panel").hidden = false;
    $("who").textContent = r.admin || key.pub.slice(0, 12) + "…";
    $("count").textContent = r.waiting.length;
    $("waiting").replaceChildren(...(r.waiting.length ? r.waiting.map(waitingCard) : [el("p", { className: "muted", textContent: "Nothing waiting. 🎉" })]));
    all = r.all; drawAll();
  } catch (e) {
    if (e.code === 403) {
      $("panel").hidden = true; $("notyet").hidden = false;
      $("addcmd").textContent = `selfnet-admin admin-add ${key.pub} "my laptop"`;
    } else msg(e.message, true);
  }
}

function show() { $("nokey").hidden = !!key; if (key) refresh(); else { $("panel").hidden = true; $("notyet").hidden = true; } }
async function setKey(k) { key = k; localStorage.setItem(STORE, k.seed); show(); }
function download() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([key.seed + "\n"], { type: "application/octet-stream" }));
  a.download = "admin.key"; a.click();
}

$("newkey").onclick = async () => {
  try {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign"]);
    const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    await setKey(await fromSeed(hex(der.slice(16, 48))));
    download();
  } catch (e) { msg("This browser can't make keys (" + e.message + "). Use a recent browser.", true); }
};
$("loadkey").onchange = async (ev) => {
  try { await setKey(await fromSeed(await ev.target.files[0].text())); } catch (e) { msg(e.message, true); }
};
$("savekey").onclick = (e) => { e.preventDefault(); download(); };
$("copy").onclick = () => navigator.clipboard.writeText($("addcmd").textContent).then(() => msg("Copied."));
$("recheck").onclick = () => refresh();
$("filter").oninput = drawAll;
document.querySelectorAll(".forget").forEach((a) => (a.onclick = (e) => {
  e.preventDefault();
  if (!confirm("Remove the admin key from this browser? Keep admin.key if you want to sign in again.")) return;
  localStorage.removeItem(STORE); key = null; show();
}));

(async () => {
  const s = localStorage.getItem(STORE);
  if (s) { try { key = await fromSeed(s); } catch { localStorage.removeItem(STORE); } }
  show();
  setInterval(() => { if (key && !$("panel").hidden) refresh(); }, 30000);
})();
