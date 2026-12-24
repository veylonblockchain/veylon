// Address book, last recipients and the "coins are flying" send animation.
// One file for the web wallet, the test wallet and the Android app (which embeds the same site files),
// so every platform looks and behaves the same. Nothing leaves the device: contacts live in this
// browser's storage, next to the wallet they belong to.
import {asName} from './handles.js';

const $ = id => document.getElementById(id);
const MAX_RECENT = 5, MAX_CONTACTS = 40;
let ctx = null;

const bookKey = () => ctx.key + '.book';
function load() {
  try {
    const b = JSON.parse(localStorage.getItem(bookKey()) || '{}');
    const ok = e => e && typeof e.a === 'string' && e.a.length > 0;
    return {contacts: (Array.isArray(b.contacts) ? b.contacts : []).filter(ok), recent: (Array.isArray(b.recent) ? b.recent : []).filter(ok)};
  } catch (_) { return {contacts: [], recent: []}; }
}
function save(b) { try { localStorage.setItem(bookKey(), JSON.stringify(b)); } catch (_) {} }

// What the user typed -> the one form we store: a canonical name, or the full address, or null.
export function normalize(raw) {
  const t = String(raw || '').trim();
  if (!t || t.startsWith('{')) return null;
  const name = asName(t);
  if (name) return name;
  const a = t.replace(/\s+/g, '');
  if (!/^vey(t?)1[0-9a-z]+$/i.test(a) || a.length < 2000) return null;
  if (!ctx.test && !a.startsWith('vey1')) return null; // the real wallet never stores a test address
  return a;
}
const isName = a => a.startsWith('vey1@');
const shortOf = a => isName(a) ? a : a.slice(0, 9) + '\u2026' + a.slice(-6);
const COLORS = ['#4c8dff', '#7a5cff', '#e5484d', '#f08a24', '#2fb344', '#12a594', '#d6409f', '#8e6f3e'];
function colorOf(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0; return COLORS[h % COLORS.length]; }

// Called after a payment was accepted by the network (or saved to send later).
export function addRecent(typed) {
  if (!ctx) return;
  const a = normalize(typed); if (!a) return;
  const b = load();
  b.recent = [{a, t: Date.now()}, ...b.recent.filter(e => e.a !== a)].slice(0, MAX_RECENT);
  save(b); draw();
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

function chip(a, label, kind) {
  const c = el('span', 'bk-chip' + ($('s-to') && normalize($('s-to').value) === a ? ' on' : ''));
  const pick = el('button', 'bk-pick'); pick.type = 'button'; pick.title = shortOf(a);
  const av = el('span', 'bk-av', (label || (isName(a) ? a.slice(5) : 'V')).trim().charAt(0).toUpperCase() || '?'); av.style.background = colorOf(a);
  pick.appendChild(av); pick.appendChild(el('span', 'bk-lbl', label || shortOf(a)));
  pick.onclick = () => {
    $('s-to').value = a; $('s-to').dispatchEvent(new Event('input', {bubbles: true}));
    draw(); const amt = $('s-amt'); if (amt) amt.focus();
  };
  c.appendChild(pick);
  const act = el('button', 'bk-act', kind === 'saved' ? '\u00d7' : '\u2606'); act.type = 'button';
  act.title = kind === 'saved' ? 'Remove from my contacts' : 'Save as a contact';
  act.setAttribute('aria-label', act.title);
  act.onclick = () => {
    if (kind === 'saved') {
      if (!confirm('Remove ' + (label || shortOf(a)) + ' from your contacts?')) return;
      const b = load(); b.contacts = b.contacts.filter(e => e.a !== a); save(b); draw();
    } else openForm(a);
  };
  c.appendChild(act);
  return c;
}

let FORM = null; // {a} while the small "add contact" form is open
function openForm(prefill) { FORM = {a: prefill || ''}; draw(); const n = $('bk-n'); if (n) n.focus(); }

function formEl() {
  const f = el('div', 'bk-form');
  const n = el('input'); n.id = 'bk-n'; n.maxLength = 24; n.placeholder = 'Name for the list (like Anna)'; n.autocomplete = 'off';
  const v = el('input'); v.id = 'bk-v'; v.placeholder = 'Short name or full address'; v.spellcheck = false; v.autocomplete = 'off'; v.autocapitalize = 'none'; v.value = FORM.a || '';
  const msg = el('p', 'bk-msg small'); msg.setAttribute('role', 'status');
  const row = el('div', 'bk-frow');
  const ok = el('button', 'btn', 'Save contact'); ok.type = 'button';
  const no = el('button', 'btn sec', 'Cancel'); no.type = 'button';
  no.onclick = () => { FORM = null; draw(); };
  ok.onclick = () => {
    const label = n.value.trim(), a = normalize(v.value);
    if (!label) { msg.textContent = 'Type a name for this contact.'; n.focus(); return; }
    if (!a) { msg.textContent = 'This is not a valid short name or address. A name looks like klomba4821; an address is long and starts with ' + (ctx.test ? 'vey1 or veyt1' : 'vey1') + '.'; v.focus(); return; }
    const b = load();
    if (b.contacts.length >= MAX_CONTACTS && !b.contacts.some(e => e.a === a)) { msg.textContent = 'The list is full (' + MAX_CONTACTS + ' contacts). Remove one first.'; return; }
    b.contacts = [...b.contacts.filter(e => e.a !== a && e.n.toLowerCase() !== label.toLowerCase()), {n: label, a}];
    save(b); FORM = null; draw();
  };
  row.appendChild(ok); row.appendChild(no);
  f.appendChild(n); f.appendChild(v); f.appendChild(msg); f.appendChild(row);
  return f;
}

function draw() {
  const box = $('s-book'); if (!box) return;
  const b = load();
  const mainnetOnly = e => ctx.test || e.a.startsWith('vey1');
  const contacts = b.contacts.filter(mainnetOnly).sort((x, y) => x.n.localeCompare(y.n)), recent = b.recent.filter(mainnetOnly);
  box.textContent = '';
  const top = el('div', 'bk-row');
  top.appendChild(el('span', 'bk-h', 'Contacts'));
  contacts.forEach(e => top.appendChild(chip(e.a, e.n, 'saved')));
  const add = el('button', 'bk-add', '+ Add'); add.type = 'button'; add.onclick = () => openForm(normalize($('s-to').value) || '');
  top.appendChild(add);
  if (!contacts.length) top.appendChild(el('span', 'bk-none', 'Save people you pay often.'));
  box.appendChild(top);
  const left = recent.filter(e => !contacts.some(c => c.a === e.a));
  if (left.length) {
    const r = el('div', 'bk-row'); r.appendChild(el('span', 'bk-h', 'Recent'));
    left.forEach(e => r.appendChild(chip(e.a, '', 'recent')));
    box.appendChild(r);
  }
  if (FORM) box.appendChild(formEl());
}

// ---------- sending animation: coins hop from your wallet to the person who gets them ----------
const SVG_WALLET = '<svg viewBox="0 0 44 36" width="44" height="36" aria-hidden="true"><rect x="2" y="7" width="38" height="27" rx="6" fill="#7a5cff"/><rect x="2" y="3" width="30" height="8" rx="4" fill="#9a84ff"/><rect x="28" y="15" width="15" height="11" rx="4" fill="#c9bfff"/><circle cx="34" cy="20.5" r="2.4" fill="#5b3fd6"/></svg>';
const SVG_PERSON = '<svg viewBox="0 0 36 44" width="36" height="44" aria-hidden="true"><circle cx="18" cy="11" r="8" fill="#4c8dff"/><path d="M3 43c0-13 7-19 15-19s15 6 15 19z" fill="#4c8dff"/><path d="M13.5 12.5q4.5 4 9 0" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"/><circle cx="14.7" cy="9.3" r="1.2" fill="#fff"/><circle cx="21.3" cy="9.3" r="1.2" fill="#fff"/></svg>';
const SVG_COIN = '<svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="#f5b301" stroke="#b97a00" stroke-width="1.5"/><path d="M6 6l4 8 4-8" fill="none" stroke="#8a5a00" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
let FX_T = 0;
export function sendAnim(state, text) {
  let fx = $('s-fx');
  if (!fx) {
    const go = $('s-go'); if (!go) return;
    fx = el('div'); fx.id = 's-fx'; fx.setAttribute('role', 'img'); fx.setAttribute('aria-label', 'Coins are being sent');
    fx.innerHTML = '<div class="fx-t"></div><div class="fx-w">' + SVG_WALLET + '</div><div class="fx-lane"><span class="fx-c"><i>' + SVG_COIN + '</i></span><span class="fx-c"><i>' + SVG_COIN + '</i></span><span class="fx-c"><i>' + SVG_COIN + '</i></span></div><div class="fx-p">' + SVG_PERSON + '<b class="fx-ok">\u2713</b></div>';
    go.insertAdjacentElement('afterend', fx);
  }
  clearTimeout(FX_T);
  if (!state) { fx.classList.remove('on', 'done'); return; }
  fx.classList.add('on'); fx.classList.toggle('done', state === 'done');
  fx.querySelector('.fx-t').textContent = text || '';
  const lane = fx.querySelector('.fx-lane'); if (lane && lane.offsetWidth) fx.style.setProperty('--w', Math.max(40, lane.offsetWidth - 20) + 'px');
}

const CSS = `
#s-book{margin:0 0 12px}
.bk-row{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:5px 0}
.bk-h{font-size:12px;opacity:.7;min-width:60px;font-weight:600}
.bk-none{font-size:12px;opacity:.6}
.bk-chip{display:inline-flex;align-items:center;max-width:100%;border:1px solid rgba(127,127,127,.4);border-radius:999px;background:rgba(127,127,127,.1);overflow:hidden}
.bk-chip.on{border-color:#2fb344;background:rgba(47,179,68,.16)}
.bk-chip button{background:none;border:0;color:inherit;font:inherit;cursor:pointer;padding:0}
.bk-pick{display:inline-flex;align-items:center;gap:6px;padding:3px 8px 3px 3px;font-size:13px;min-height:30px;min-width:0}
.bk-av{width:24px;height:24px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:12px;flex:none}
.bk-lbl{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:190px}
.bk-act{padding:0 11px 0 5px;border-left:1px solid rgba(127,127,127,.25);font-size:15px;opacity:.65;min-height:30px}
.bk-act:hover{opacity:1}
.bk-add{background:none;border:1px dashed rgba(127,127,127,.6);color:inherit;font:inherit;font-size:13px;border-radius:999px;padding:4px 12px;cursor:pointer;min-height:30px}
.bk-form{margin:8px 0;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:12px;background:rgba(127,127,127,.07)}
.bk-form input{display:block;width:100%;box-sizing:border-box;margin:0 0 6px}
.bk-frow{display:flex;gap:8px}
.bk-msg{min-height:1.2em;margin:2px 0 6px;color:#e5484d}
#s-fx{position:relative;display:none;height:76px;margin-top:10px;border-radius:14px;background:linear-gradient(180deg,rgba(76,141,255,.10),rgba(122,92,255,.12));overflow:hidden}
#s-fx.on{display:block}
#s-fx .fx-t{position:absolute;top:5px;left:0;right:0;text-align:center;font-size:12px;opacity:.8}
#s-fx .fx-w,#s-fx .fx-p{position:absolute;bottom:6px}
#s-fx .fx-w{left:14px;transform-origin:50% 100%;animation:fxw .8s ease-in-out infinite}
#s-fx .fx-p{right:14px}
#s-fx .fx-lane{position:absolute;left:68px;right:62px;top:0;bottom:0}
#s-fx .fx-c{position:absolute;left:0;top:34px;width:20px;height:20px;opacity:0;animation:fxx 1.5s linear infinite}
#s-fx .fx-c i{display:block;width:20px;height:20px;animation:fxy 1.5s ease-in-out infinite}
#s-fx .fx-c:nth-child(2),#s-fx .fx-c:nth-child(2) i{animation-delay:.5s}
#s-fx .fx-c:nth-child(3),#s-fx .fx-c:nth-child(3) i{animation-delay:1s}
#s-fx .fx-ok{display:none;position:absolute;top:-6px;right:-8px;width:20px;height:20px;border-radius:50%;background:#2fb344;color:#fff;font-size:13px;line-height:20px;text-align:center}
#s-fx.done .fx-c{display:none}
#s-fx.done .fx-w{animation:none}
#s-fx.done .fx-ok{display:block}
#s-fx.done .fx-p{animation:fxj .5s ease-out 3}
@keyframes fxx{0%{transform:translateX(0);opacity:0}12%{opacity:1}85%{opacity:1}100%{transform:translateX(var(--w,120px));opacity:0}}
@keyframes fxy{0%,100%{transform:translateY(0)}50%{transform:translateY(-22px)}}
@keyframes fxw{0%,100%{transform:scale(1)}50%{transform:scale(1.07)}}
@keyframes fxj{50%{transform:translateY(-12px)}}
@media (prefers-reduced-motion:reduce){#s-fx *{animation:none!important}#s-fx .fx-c{opacity:1}#s-fx .fx-c:nth-child(1){left:0}#s-fx .fx-c:nth-child(2){left:30%}#s-fx .fx-c:nth-child(3){left:60%}}
`;

export function initBook(context) {
  ctx = context;
  if (!$('s-to')) return;
  const st = document.createElement('style'); st.textContent = CSS; document.head.appendChild(st);
  let box = $('s-book');
  if (!box) {
    box = el('div'); box.id = 's-book';
    const label = $('s-to').previousElementSibling;
    (label && label.tagName === 'LABEL' ? label : $('s-to')).insertAdjacentElement('beforebegin', box);
  }
  $('s-to').addEventListener('input', draw);
  draw();
}
