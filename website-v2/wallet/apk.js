// Inside the Android app only: update check. The list is accepted only with a valid ML-DSA-65
// signature of the pinned release key; the app then checks size and SHA-256 of the package.
import init, {release_verify} from './pkg/veylon_wasm.js';
const BASE = 'https://aegisai-sol.github.io/veylon-site/downloads/';
const PK = 'ac769519b7fdfb301c06f36c09043f8a6bb6faa4aeb6b614490587c44d0f5fef70aaaa591a4fbfed17149fc086986779ad1d041c970067336cc234db2e3fddde75e6faa760078d91695e2634eeca18fc15e3a212b357034c9e211e4e2be09c4fc6456dc78f746d359a9cbf34de7df44564747666133b7f3fb8ac247b92328c6a746054b7f95b6ecab23fbb528b19565ebd1c14270c9935a171386a8fcf03f5e47efe9c1c94b8cb03cf0c39ebedcaba51d62eef96248649caf4b24d94152c3395e4c7e7d44b3d2602522fce0fcedf79c9492282a27fd66ed12c6715754a9a6722989a649755ba075c56e7c45ec22d8099299e7e6b4aee2ee2feea3b2128d5ae947dc5822c2121a274f58604c867a66f81ba15fdb11e8f0694a185ef76583e0bb083cf10068934f2be4a08ad6d2106a8cda9ee196e746ca9d065fbf734340c639a9739b3040d97799e0ec2c007ce50fda2426640ffa56a24bd3b14ffc7b6583e337678caa7b110aa1dc22ee86fd3eaa10b3d1d227fe75b2a1ea6cbf28b9e717aa92311dc3e571f241c913e17f0b8fb3a1f032e94de5f01e7e98ee760da8e39a0173cc48976acb15e95b33d80b7e8272fdf6898e078e291eda3141f11681d3830c531429b4e012c4955d031f9f866ea8a63202627f95985666ae430488f4549b2fd876fe11775144767312224445bd4963cd22a4f67c87dcc1dfc5b6ceb8cf9ba33789af00cfb8cdc27590c0f45593669aee9ca935891f8766441e652d627a25a9a803613469863188ab9aec6697cd00689cb3f21bddbf34ca428e3461217a1fe02dc739eca9f74a03162b9fe6f990c8ad448d15b260726dcd9b1cadbadd14bd1c197d629f0e6beeab3d9d8bb3665db20bc6f8741282b781e11c145f75cce087821bd5d5173688a422da05062653b508bb74311928062c3d6bdf60e2f3321cbd977b3e5dc5056c0fef1a0b6c8d8187999b8aded263013204e7fb548daee5e0d5429dbf131171edbddc6df30a15e68b2dc39a2c93f445517fc90ccae4f5d8d23f6ac02aac407c448f3f5f02d7868668a61b94949e7e0ac20c92bec180d30850f9f763335b56762597fd103c09c86890f6d5a05d307ccddc99ca4607303ccfa0fb87f9623ea42a5b2b7061e5ff4417df409e0f0bbf425a4f47677a9cebce3b085b5083b8534b7c2dc55d2607a4e28fc912528efa1cb6fe79e1254573d7615569e1514b6ac3c7f9e5113dd38de725f4a775da5c36454705fb9f43bdc7f31fae00c6be973059a1a696509410937863479663bc79c267074cbbc89e1cd691b2c31560996a7264cdd1db1c5aae1e09ce580eb613ccf07d6ce52ecf268a7029fd464889c3deb5ca7449f76f5b200b36dba96e28b29d98fe6bf60c4af4ad93a538e27c338cc2f9c6a7f507ebe275b72341828bd91f931b83dbf322ac3d9b003b53c9af40347b6514916f74d242650435dc556b01090318e80ca86c61432de57317d6723d4889e162f72b80e6ece9d90063dc2b111a1dfc03eb99c093de27c54c17a4c7b7f4b4df90a717a681108cee6213e0d7e5499e273a571c5cbab4a90bce9e7c146bf73a2c7742ee06f27f5642f41e47d80fa28ac38ce8d034df31f242c35627538aaa103f5016bf0dfb328fdc12c7678b86e3cffaf4003a7b545eca61bf444f516bba5762ba3cb73184868f5191d7548f5e1525e5942d143c8600164622976243598a3126474aec5ea6202c1f72453f5f164bbf1a5f0800a721dac86424f792753f402dac0969e5a69fc2deef662da34383448b77d09094565b901fc576cbf53020c33e8fb4ae68203f1ca56ba2939c36b308916e678bebd9cee2b5bd2177757184d4bc00b55fe21a813869943e96d0940e6f7a715a1cb3b96b2fcc4f1a49ffbe7341154e17d139b1f32ecb018350424ea69e1022b94cca29c717bd08e2521b347f97b1918d6ebaad6dec9a32f48028a3dd05eae1bdfa3027040861de38f98733c12f3370f72e41609d0bb84f97fe17f3a2a4c3cdd6626ca886ca6535885a1f175e1ddf6d4fc4371242b3f5841306e8efcf5b222803488623511cce0df78af462bd4e27ea5f6cd2855e506fec628973c2b5f4da9de8a5259fcd12963e3199ff9e1aa0f4c607c6e59afff0fb556d065bb4860df606fbec7497facc02f475100c35d4f0fc3cc3e2f98319c098b3c76eac15b2c731254ca4bf065d2c986866e6c3626e7562f5d741c6ec7aa9716beb52452073db4e2317bc7e2cf303ce1869e7020bfc235c8a7fb9bf300235cb4e92d87a0d47f5d01a10b2cdeb3626e7602536bdf9f9a22e3b0468e886c09aa508c4bbdf8e73a4d628e5e23d0021d11efb9d36f45acb4df0ac70f8305ae2dedd7fc0d7900c977d813e5af5146c6cb105d839ed0760b9e9bbcc6696e6ce904d3cf6a5cb44c4feaa7775aa5fe75329465828dfa5f6db4ca868657fe925676d3b7aeb03f24eb3bdf8dc05cef27939b87a4fb8568a961f15fe5524a2dc39d6cf3117288df0f5dfacfc831137f8a8537d5782ef05e80d1f4b09d0b9b7d79947e1e183b0c0e51b1069197e794d55692ee45ef6520445fd6092e2128631381064414cefef8566ee626f19670d1c71498c0e24410a16ebaad731fd1cd9391f8b1aa4973ca059856b33732ae30c2f8ecf9f7aa97f6ac29e721a998e904a41efb8d2d02d751e36c2a1b8f68e53f8204a433b12817c1cfee39292134a86f14f1572b376ae0ffee2e031c95c7d66a1f9ecb66d49135dac49a1066ddf2d3';

export async function checkUpdate(list, sig, current, verify) {
  if (!verify(list, sig, PK)) throw new Error('Rejected: the update list has a bad signature.');
  const m = JSON.parse(new TextDecoder().decode(list));
  if (m.product !== 'veylon-android' || !Number.isInteger(m.versionCode)) throw new Error('Rejected: this is not the Android update list.');
  return m.versionCode > current ? m : null;   // never go back to an older version
}

// Newer page files than the ones inside the APK: the list must carry a valid ML-DSA-65 signature of the
// pinned release key; the app then checks every file against the SHA-256 in that list.
export async function checkContentList(list, sig, current, verify) {
  if (!verify(list, sig, PK)) throw new Error('Rejected: the content list has a bad signature.');
  const m = JSON.parse(new TextDecoder().decode(list));
  if (m.product !== 'veylon-android-content' || !Number.isInteger(m.seq) || typeof m.files !== 'object') throw new Error('Rejected: this is not the content list.');
  return m.seq > current ? m : null;   // never go back to an older bundle
}

async function runContent() {
  try {
    await init({module_or_path: new URL('./pkg/veylon_wasm_bg.wasm', import.meta.url)});
    const get = async f => { const r = await fetch(BASE + f, {cache: 'no-store'}); if (!r.ok) throw new Error('HTTP ' + r.status); return r; };
    const list = new Uint8Array(await (await get('content.json')).arrayBuffer()), sig = await (await get('content.json.mldsa65.sig')).text();
    const m = await checkContentList(list, sig, Number(VeyAndroid.contentSeq()), release_verify);
    if (m) VeyAndroid.applyContent(new TextDecoder().decode(list));
  } catch (e) { /* offline or not published yet: keep what runs now */ }
}

function contentBanner(text) {
  if (!/^ready/.test(text) || document.getElementById('vey-content-banner')) return;
  const b = document.createElement('div');
  b.id = 'vey-content-banner';
  b.style.cssText = 'position:fixed;left:8px;right:8px;bottom:8px;z-index:99999;background:#2a1a5e;color:#fff;border:1px solid #8b5cf6;border-radius:10px;padding:10px 12px;font:14px system-ui;display:flex;gap:10px;align-items:center;justify-content:space-between';
  b.innerHTML = '<span>New app pages are ready.</span><button type="button" style="background:#8b5cf6;color:#fff;border:0;border-radius:8px;padding:8px 12px">Reload</button>';
  b.querySelector('button').onclick = () => VeyAndroid.reloadNow();
  document.body.append(b);
}

async function run(say, quiet) {
  const get = async f => { const r = await fetch(BASE + f, {cache: 'no-store'}); if (!r.ok) throw new Error('Cannot reach the update list (HTTP ' + r.status + ').'); return r; };
  if (!quiet) say('Checking...');
  try {
    await init({module_or_path: new URL('./pkg/veylon_wasm_bg.wasm', import.meta.url)});
    const list = new Uint8Array(await (await get('android.json')).arrayBuffer()), sig = await (await get('android.json.mldsa65.sig')).text();
    const m = await checkUpdate(list, sig, VeyAndroid.versionCode(), release_verify);
    if (!m) return quiet || say('You have the newest version.');
    if (!confirm('Version ' + m.version + ' is available. Download and install it? Your wallet stays on this phone.')) return say('Update skipped.');
    VeyAndroid.update(BASE + m.file, m.sha256, String(m.size));
  } catch (e) { if (!quiet) say(e.message || String(e)); }
}

if (typeof window !== 'undefined' && window.VeyAndroid && window.VeyAndroid.versionCode) {
  const pane = document.getElementById('t-settings');
  const box = document.createElement('div');
  box.innerHTML = '<h4>App updates</h4><button class="btn sec" type="button">Check for update</button><p class="small mut" role="status"></p>';
  const say = t => box.querySelector('p').textContent = t;
  window.veyUpdateStatus = say;
  box.querySelector('button').onclick = () => run(say);
  pane.append(box);
  // asked once when the app opens, and again when it comes back after 30 minutes or more
  let asked = Date.now();
  setTimeout(() => run(say, true), 1500);
  if (window.VeyAndroid.applyContent) {
    window.veyContentStatus = contentBanner;
    setTimeout(runContent, 2500);
    setTimeout(() => window.VeyAndroid.liveOk && VeyAndroid.liveOk(), 15000);   // it started and ran: keep this bundle
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && Date.now() - asked > 1800000) { asked = Date.now(); run(say, true); if (window.VeyAndroid.applyContent) runContent(); }
  });
}
