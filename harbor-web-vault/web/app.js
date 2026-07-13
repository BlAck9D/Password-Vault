"use strict";

// Version 2 separates the password-derived key (KEK) from a random data key
// (DEK). The KEK wraps the DEK; each record and file is then AES-256-GCM
// encrypted with the DEK. Only encrypted ciphertext is persisted.
const STORAGE_KEY = "harbor-vault-v1";
const FILE_DB = "harbor-vault-files-v1";
const FILE_STORE = "encrypted-files";
const KDF_ITERATIONS = 600000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let dataKey = null;
let vault = { version: 2, items: [] };
let idleTimer = null;
let pendingFiles = [];
let removedAttachmentIds = new Set();

const $ = (id) => document.getElementById(id);
const unlockScreen = $("unlock-screen"), vaultScreen = $("vault-screen");
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (value) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const randomBytes = (length) => crypto.getRandomValues(new Uint8Array(length));
const randomId = () => crypto.randomUUID();
const aad = (value) => encoder.encode(value);

function showToast(message) { const t = $("toast"); t.textContent = message; t.classList.add("show"); setTimeout(() => t.classList.remove("show"), 2400); }
function bytesLabel(size) { return size < 1024 * 1024 ? `${Math.ceil(size / 1024)} KB` : `${(size / (1024 * 1024)).toFixed(1)} MB`; }
function escapeHtml(value) { const div = document.createElement("div"); div.textContent = value; return div.innerHTML; }

async function deriveKek(password, salt, iterations = KDF_ITERATIONS) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function importDataKey(raw) { return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]); }
async function encrypt(key, bytes, context) { const nonce = randomBytes(12); return { nonce: b64(nonce), ciphertext: b64(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(context) }, key, bytes)) }; }
async function decrypt(key, sealed, context) { return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(sealed.nonce), additionalData: aad(context) }, key, unb64(sealed.ciphertext)); }

function openFileDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(FILE_DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(FILE_STORE, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
async function storeFile(file) {
  if (file.size > MAX_FILE_BYTES) throw new Error(`${file.name} exceeds the 50 MB per-file limit.`);
  const id = randomId();
  const sealed = await encrypt(dataKey, await file.arrayBuffer(), `harbor-file-v2:${id}`);
  const db = await openFileDb();
  await new Promise((resolve, reject) => { const tx = db.transaction(FILE_STORE, "readwrite"); tx.objectStore(FILE_STORE).put({ id, ...sealed }); tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); });
  db.close();
  return { id, name: file.name || "unnamed file", size: file.size, type: file.type || "application/octet-stream", addedAt: new Date().toISOString() };
}
async function getFile(id) {
  const db = await openFileDb();
  const value = await new Promise((resolve, reject) => { const request = db.transaction(FILE_STORE).objectStore(FILE_STORE).get(id); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); });
  db.close(); return value;
}
async function removeFile(id) {
  const db = await openFileDb();
  await new Promise((resolve, reject) => { const tx = db.transaction(FILE_STORE, "readwrite"); tx.objectStore(FILE_STORE).delete(id); tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); });
  db.close();
}
async function replaceFiles(storedFiles) {
  if (!storedFiles.every(stored => stored && typeof stored.id === "string" && typeof stored.nonce === "string" && typeof stored.ciphertext === "string")) throw new Error("Backup contains an invalid encrypted file.");
  const db = await openFileDb();
  await new Promise((resolve, reject) => { const tx = db.transaction(FILE_STORE, "readwrite"); const store = tx.objectStore(FILE_STORE); store.clear(); storedFiles.forEach(stored => store.put(stored)); tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); });
  db.close();
}
async function deleteLocalArchive() {
  localStorage.removeItem(STORAGE_KEY);
  await new Promise((resolve, reject) => { const request = indexedDB.deleteDatabase(FILE_DB); request.onsuccess = resolve; request.onerror = () => reject(request.error); request.onblocked = () => reject(new Error("Close other Harbor Archive tabs, then try again.")); });
}

async function createV2(password, existingVault = { version: 2, items: [] }) {
  const salt = randomBytes(16);
  const kek = await deriveKek(password, salt);
  const rawDek = randomBytes(32);
  dataKey = await importDataKey(rawDek);
  const wrappedKey = await encrypt(kek, rawDek, "harbor-vault-v2:wrapped-key");
  vault = { version: 2, items: existingVault.items || [] };
  const envelope = { version: 2, kdf: { salt: b64(salt), iterations: KDF_ITERATIONS }, wrappedKey, vault: null };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
  await persistVault();
}
async function persistVault() {
  const envelope = JSON.parse(localStorage.getItem(STORAGE_KEY));
  envelope.vault = await encrypt(dataKey, encoder.encode(JSON.stringify(vault)), "harbor-vault-v2:metadata");
  localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
}
async function unlock(password) {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) { await createV2(password); return; }
  const envelope = JSON.parse(raw);
  if (envelope.version === 1) {
    // Existing local vaults are upgraded only after the old passphrase decrypts.
    const legacyKey = await deriveKek(password, unb64(envelope.salt), envelope.iterations);
    const oldVault = JSON.parse(decoder.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(envelope.nonce) }, legacyKey, unb64(envelope.ciphertext))));
    await createV2(password, oldVault);
    return;
  }
  if (envelope.version !== 2 || !envelope.kdf || envelope.kdf.iterations !== KDF_ITERATIONS) throw new Error("Unsupported vault format.");
  const kek = await deriveKek(password, unb64(envelope.kdf.salt), envelope.kdf.iterations);
  dataKey = await importDataKey(await decrypt(kek, envelope.wrappedKey, "harbor-vault-v2:wrapped-key"));
  vault = JSON.parse(decoder.decode(await decrypt(dataKey, envelope.vault, "harbor-vault-v2:metadata")));
}
function lock() { dataKey = null; vault = { version: 2, items: [] }; clearTimeout(idleTimer); vaultScreen.hidden = true; unlockScreen.hidden = false; $("master-password").focus(); showToast("Archive locked"); }
function resetIdle() { clearTimeout(idleTimer); idleTimer = setTimeout(lock, 5 * 60 * 1000); }

function filteredItems() { const term = $("search").value.trim().toLowerCase(); return vault.items.filter(i => !term || [i.title, i.url, i.username, i.notes, ...(i.attachments || []).map(a => a.name)].join(" ").toLowerCase().includes(term)); }
function render() {
  const items = filteredItems(); $("item-count").textContent = vault.items.length; $("empty-state").hidden = vault.items.length !== 0;
  const list = $("item-list"); list.replaceChildren();
  for (const item of items) { const button = document.createElement("button"); const files = item.attachments?.length || 0; button.className = "item"; button.type = "button"; button.innerHTML = `<span class="item-icon">${escapeHtml(item.title.slice(0, 1).toUpperCase() || "*")}</span><span class="item-info"><span class="item-title">${escapeHtml(item.title)}</span><span class="item-subtitle">${escapeHtml(item.username || item.url || item.notes || "Secure note")}</span></span><span class="item-meta">${files ? `${files} file${files === 1 ? "" : "s"}` : "record"}</span><span class="item-arrow">-&gt;</span>`; button.addEventListener("click", () => openItem(item)); list.append(button); }
}
function renderAttachments(attachments) {
  const list = $("attachment-list"); list.replaceChildren();
  for (const attachment of attachments) { const row = document.createElement("div"); row.className = "attachment"; const isPending = attachment.pending; row.innerHTML = `<span class="attachment-name">${escapeHtml(attachment.name)}</span><span class="attachment-meta">${isPending ? "ready to encrypt" : bytesLabel(attachment.size)}</span>${isPending ? "" : `<button type="button" data-download="${attachment.id}">Download</button>`}<button type="button" data-remove="${attachment.id}">Remove</button>`; list.append(row); }
  list.querySelectorAll("[data-remove]").forEach(button => button.addEventListener("click", () => { const id = button.dataset.remove; if (pendingFiles.some(file => file.id === id)) pendingFiles = pendingFiles.filter(file => file.id !== id); else removedAttachmentIds.add(id); renderAttachments([...currentAttachments().filter(a => !removedAttachmentIds.has(a.id)), ...pendingFiles]); }));
  list.querySelectorAll("[data-download]").forEach(button => button.addEventListener("click", () => downloadAttachment(button.dataset.download)));
}
function currentAttachments() { const item = vault.items.find(i => i.id === $("item-id").value); return item?.attachments || []; }
function openItem(item = null) {
  $("item-form").reset(); pendingFiles = []; removedAttachmentIds = new Set(); $("form-error").hidden = true; $("item-id").value = item?.id || ""; $("dialog-title").textContent = item ? "Open secure item" : "New secure item";
  $("item-title").value = item?.title || ""; $("item-url").value = item?.url || ""; $("item-username").value = item?.username || ""; $("item-password").value = item?.password || ""; $("item-notes").value = item?.notes || ""; $("delete-item").hidden = !item; renderAttachments(item?.attachments || []); $("item-dialog").showModal(); $("item-title").focus();
}
async function downloadAttachment(id) {
  try { const metadata = currentAttachments().find(a => a.id === id); const stored = await getFile(id); if (!metadata || !stored) throw new Error("Encrypted file is unavailable on this device."); const plain = await decrypt(dataKey, stored, `harbor-file-v2:${id}`); const url = URL.createObjectURL(new Blob([plain], { type: metadata.type })); const link = document.createElement("a"); link.href = url; link.download = metadata.name; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); showToast("Decrypted file downloaded"); } catch (error) { $("form-error").textContent = error.message; $("form-error").hidden = false; }
}
function securePassword(length, symbols) { const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789" + (symbols ? "!@#$%^&*()-_=+[]{};:,.?" : ""); const data = crypto.getRandomValues(new Uint32Array(length)); return Array.from(data, n => chars[n % chars.length]).join(""); }
function setGenerated() { $("generated-password").textContent = securePassword(+$('password-length').value, $('symbols').checked); }

$("unlock-form").addEventListener("submit", async event => { event.preventDefault(); const password = $("master-password").value, error = $("unlock-error"); error.hidden = true; if (password.length < 12 && !localStorage.getItem(STORAGE_KEY)) { error.textContent = "Choose a passphrase with at least 12 characters."; error.hidden = false; return; } try { await unlock(password); $("master-password").value = ""; unlockScreen.hidden = true; vaultScreen.hidden = false; render(); resetIdle(); } catch (_) { dataKey = null; error.textContent = "Could not open this archive. Check the passphrase."; error.hidden = false; } });
$("reset-archive").addEventListener("click", async () => { if (!confirm("Start a new archive? This permanently deletes the current encrypted archive and attached files on this browser.")) return; try { await deleteLocalArchive(); location.reload(); } catch (error) { $("unlock-error").textContent = error.message || "Could not reset this archive."; $("unlock-error").hidden = false; } });
$("add-item").addEventListener("click", () => openItem()); document.querySelector("[data-add-item]").addEventListener("click", () => openItem()); $("lock-vault").addEventListener("click", lock); $("search").addEventListener("input", render);
$("file-upload").addEventListener("change", event => { const next = [...event.target.files].map(file => Object.assign(file, { id: randomId(), pending: true })); const tooLarge = next.find(file => file.size > MAX_FILE_BYTES); if (tooLarge) { $("form-error").textContent = `${tooLarge.name} exceeds the 50 MB limit.`; $("form-error").hidden = false; } else { pendingFiles.push(...next); renderAttachments([...currentAttachments().filter(a => !removedAttachmentIds.has(a.id)), ...pendingFiles]); } event.target.value = ""; });
$("item-form").addEventListener("submit", async event => { event.preventDefault(); const title = $("item-title").value.trim(); if (!title) return; const error = $("form-error"); error.hidden = true; try { const id = $("item-id").value || randomId(); const existing = vault.items.find(i => i.id === id); const attachmentBase = (existing?.attachments || []).filter(a => !removedAttachmentIds.has(a.id)); const newAttachments = []; for (const file of pendingFiles) newAttachments.push(await storeFile(file)); for (const fileId of removedAttachmentIds) await removeFile(fileId); const record = { id, title, url: $("item-url").value.trim(), username: $("item-username").value.trim(), password: $("item-password").value, notes: $("item-notes").value.trim(), attachments: [...attachmentBase, ...newAttachments], updatedAt: new Date().toISOString() }; const index = vault.items.findIndex(i => i.id === id); if (index >= 0) vault.items[index] = record; else vault.items.unshift(record); await persistVault(); $("item-dialog").close(); render(); showToast("Item and files encrypted"); } catch (err) { error.textContent = err.message || "Could not encrypt this item."; error.hidden = false; } });
$("delete-item").addEventListener("click", async () => { const id = $("item-id").value, item = vault.items.find(i => i.id === id); for (const attachment of item?.attachments || []) await removeFile(attachment.id); vault.items = vault.items.filter(i => i.id !== id); await persistVault(); $("item-dialog").close(); render(); showToast("Item deleted"); });
document.querySelectorAll("[data-close]").forEach(button => button.addEventListener("click", () => $("item-dialog").close())); document.querySelectorAll("[data-toggle-password]").forEach(button => button.addEventListener("click", () => { const input = button.previousElementSibling; input.type = input.type === "password" ? "text" : "password"; button.textContent = input.type === "password" ? "Show" : "Hide"; }));
$("generate-password").addEventListener("click", () => { setGenerated(); $("generator-dialog").showModal(); }); $("password-length").addEventListener("input", () => { $("password-length-output").textContent = $("password-length").value; setGenerated(); }); $("symbols").addEventListener("change", setGenerated); $("copy-generated").addEventListener("click", async () => { await navigator.clipboard.writeText($("generated-password").textContent); showToast("Password copied - clipboard clearing is browser-managed"); }); $("use-generated").addEventListener("click", () => { const password = $("generated-password").textContent; $("generator-dialog").close(); openItem(); $("item-password").value = password; });
$("export-vault").addEventListener("click", async () => { try { const envelope = JSON.parse(localStorage.getItem(STORAGE_KEY)); const files = []; for (const item of vault.items) for (const attachment of item.attachments || []) { const stored = await getFile(attachment.id); if (stored) files.push(stored); } const blob = new Blob([JSON.stringify({ format: "harbor-encrypted-backup-v2", exportedAt: new Date().toISOString(), envelope, files })], { type: "application/json" }); const url = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = url; link.download = `harbor-encrypted-archive-${new Date().toISOString().slice(0, 10)}.json`; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); showToast("Encrypted archive downloaded"); } catch (_) { showToast("Could not export the encrypted archive"); } });
$("import-vault").addEventListener("click", () => $("import-file").click());
$("import-file").addEventListener("change", async event => { const file = event.target.files[0]; event.target.value = ""; if (!file) return; try { const backup = JSON.parse(await file.text()); if (backup.format !== "harbor-encrypted-backup-v2" || backup.envelope?.version !== 2 || !Array.isArray(backup.files)) throw new Error("This is not a supported Harbor encrypted archive."); if (!confirm("Restore this encrypted archive? It will replace the current archive on this browser.")) return; await replaceFiles(backup.files); localStorage.setItem(STORAGE_KEY, JSON.stringify(backup.envelope)); lock(); $("unlock-submit").textContent = "Open archive"; $("new-vault-hint").hidden = true; showToast("Encrypted archive restored. Enter its passphrase to open it."); } catch (err) { showToast(err.message || "Could not restore this archive."); } });
["click", "keydown", "pointerdown"].forEach(event => document.addEventListener(event, () => dataKey && resetIdle()));
if (!window.isSecureContext && location.hostname !== "localhost") { $("unlock-error").textContent = "Use HTTPS to protect this archive."; $("unlock-error").hidden = false; }
const isNew = !localStorage.getItem(STORAGE_KEY); $("unlock-submit").textContent = isNew ? "Create encrypted archive" : "Open archive"; $("new-vault-hint").hidden = !isNew;
