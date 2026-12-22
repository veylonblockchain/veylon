// What the web wallet keeps on this device.
// The recovery key stays in localStorage (tiny, encrypted). The synced coins are a cache that can be
// rebuilt from the chain; a mining wallet has thousands of them (megabytes), so it goes to IndexedDB.

/** Base64 of any size: spreading a large array into one call overflows the stack on phones. */
export function b64(buf) {
  const u = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(s);
}
export const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

const DB = 'veylon-wallet', STORE = 'state';
function open() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function run(mode, op) {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const t = db.transaction(STORE, mode);
      const q = op(t.objectStore(STORE));
      t.oncomplete = () => resolve(q.result);
      t.onerror = t.onabort = () => reject(t.error);
    });
  } finally { db.close(); }
}
export async function saveState(name, key, state) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, new TextEncoder().encode(state));
  await run('readwrite', s => s.put({iv, ct}, name));
}
/** The cached state, or null when there is none or it was written with another password. */
export async function loadState(name, key) {
  try {
    const r = await run('readonly', s => s.get(name));
    if (!r) return null;
    return new TextDecoder().decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: r.iv}, key, r.ct));
  } catch (_) { return null; }
}
export async function dropState(name) {
  try { await run('readwrite', s => s.delete(name)); } catch (_) {}
}
