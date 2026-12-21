// Selfnet registry page: owner key in the browser, signed requests.
// The key is the same format as selfnet-host's owner.key (hex ed25519 seed).
"use strict";
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const b64url2b64 = (s) => s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
const PKCS8 = unhex("302e020100300506032b657004220420");
let key = null; // {priv: CryptoKey, pub: base64, seed: hex}

function msg(text, bad) { $("msg").textContent = text; $("msg").className = bad ? "err" : ""; }

async function fromSeed(seedHex) {
  const seed = unhex(seedHex.trim());
  if (seed.length !== 32) throw new Error("that doesn't look like an owner.key");
  const der = new Uint8Array(48); der.set(PKCS8); der.set(seed, 16);
  const priv = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  return { priv, pub: b64url2b64(jwk.x), seed: hex(seed) };
}

async function sha256hex(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }

async function call(kind, name, purpose = "", dynamic = false) {
  const ts = Math.floor(Date.now() / 1000);
  let m = `selfnet-registry/1\n${kind}\n${name}\n${ts}\n${await sha256hex("")}`;
  if (purpose || dynamic) m += `\n${await sha256hex(purpose)}\n${dynamic}`;
  const sig = b64(await crypto.subtle.sign("Ed25519", key.priv, enc.encode(m)));
  const body = { kind, name, pubkey: key.pub, ts, sig };
  if (purpose) body.purpose = purpose;
  if (dynamic) body.dynamic = true;
  const r = await fetch("/v1/request", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j;
}

const myNames = () => JSON.parse(localStorage.getItem("selfnet.names") || "[]");
function remember(n) { const l = myNames(); if (!l.includes(n)) { l.push(n); localStorage.setItem("selfnet.names", JSON.stringify(l)); } }

async function showMine() {
  const names = myNames();
  if (!names.length) { $("mine").innerHTML = ""; return; }
  const t = document.createElement("table");
  t.innerHTML = "<tr><th>Your requests</th><th>Status</th></tr>";
  for (const n of names) {
    const tr = t.insertRow(); tr.insertCell().textContent = n;
    const c = tr.insertCell(); c.textContent = "…";
    call("status", n).then((r) => {
      c.textContent = r.status + (r.dynamic ? " · app" : r.dynamic_requested ? " · app waiting for approval" : "") + (r.message ? " — " + r.message : "");
      c.className = r.status;
    }).catch((e) => { c.textContent = e.message; c.className = "err"; });
  }
  $("mine").replaceChildren(t);
}

function show() {
  $("nokey").hidden = !!key; $("haskey").hidden = !key;
  if (key) { $("pub").textContent = key.pub.slice(0, 12) + "…"; showMine(); }
}

async function setKey(k) { key = k; localStorage.setItem("selfnet.ownerkey", k.seed); show(); }

$("newkey").onclick = async () => {
  try {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign"]);
    const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    await setKey(await fromSeed(hex(der.slice(16, 48))));
    download();
    msg("Key created and downloaded as owner.key. Keep that file safe: it is your ownership.");
  } catch (e) { msg("This browser can't make keys (" + e.message + "). Use a recent browser, or the selfnet command.", true); }
};
$("loadkey").onchange = async (ev) => {
  try { await setKey(await fromSeed(await ev.target.files[0].text())); msg("Owner key loaded."); }
  catch (e) { msg(e.message, true); }
};
function download() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([key.seed + "\n"], { type: "application/octet-stream" }));
  a.download = "owner.key"; a.click();
}
$("savekey").onclick = (e) => { e.preventDefault(); download(); };
$("forget").onclick = (e) => {
  e.preventDefault();
  if (!confirm("Remove the owner key from this browser? Without a backup you lose your names.")) return;
  localStorage.removeItem("selfnet.ownerkey"); key = null; show();
};
$("dynamic").onchange = () => { $("dynhint").hidden = !$("dynamic").checked; $("purpose").required = $("dynamic").checked; };
const ending = () => document.querySelector("input[name=mode]:checked").value === "ending";
document.querySelectorAll("input[name=mode]").forEach((r) => (r.onchange = () => {
  const end = ending();
  $("namelabel").textContent = end ? "Ending" : "Name";
  $("name").placeholder = end ? "mything" : $("name").dataset.site || $("name").placeholder;
  $("purposelabel").textContent = end ? "What is this ending for?" : "What will it host?";
  $("endhint").hidden = !end; $("dynrow").hidden = end; $("dynhint").hidden = true;
  $("purpose").required = end;
  if (end) $("dynamic").checked = false;
}));
$("name").dataset.site = $("name").placeholder;
$("claim").onsubmit = async (e) => {
  e.preventDefault();
  let n = $("name").value.trim().toLowerCase().replace(/\.$/, "");
  if (ending()) {
    n = n.replace(/^\./, "");
    if (n.includes(".")) { msg("An ending is one word, without dots (like mything).", true); return; }
  } else if (!n.includes(".")) { msg(`A site name needs an ending, like ${n}.${$("name").dataset.site.split(".").pop()}. To ask for a new ending, choose "A new ending".`, true); return; }
  try {
    const r = await call("claim", n, $("purpose").value.trim(), $("dynamic").checked);
    remember(n); msg(r.message); $("claim").reset(); document.querySelector("input[name=mode]").dispatchEvent(new Event("change")); showMine();
  } catch (err) { msg(err.message, true); }
};

(async () => {
  const s = localStorage.getItem("selfnet.ownerkey");
  if (s) { try { key = await fromSeed(s); } catch { localStorage.removeItem("selfnet.ownerkey"); } }
  show();
})();
