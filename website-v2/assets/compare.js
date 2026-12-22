// Veylon and popular blockchains, side by side. Used by compare.html.
// Each cell: [text, tone, tag]. tone: g = strength, y = partial or with a caveat, r = weakness, '' = plain fact.
// Tags on the Veylon column say what stage it is: LIVE, EARLY, PREVIEW.
// Honest disclosure: always highlight where established networks are stronger too.
'use strict';
const CMP_DATE = '20 December 2026';
const CMP_NETS = ['Veylon', 'Bitcoin', 'Ethereum', 'Solana', 'XRP Ledger', 'Stellar', 'Zcash', 'Filecoin / Arweave'];
const CMP_ROWS = [
  ['Post-quantum security', [
    ['ML-DSA-65 (FIPS 204) & ML-KEM-768 (FIPS 203) from block zero; crypto-agility built in', 'g', 'LIVE'],
    ['No (ECDSA/Schnorr); BIP-360 is a draft', 'r'],
    ['Not yet (ECDSA/BLS); upgrade planned', 'r'],
    ['Ed25519; optional PQ vault only', 'y'],
    ['No (ECDSA / Ed25519)', 'r'],
    ['No (Ed25519)', 'r'],
    ['Not on mainnet; PQ testnet since Dec 2026', 'y'],
    ['No (classical secp256k1 / BLS / RSA)', 'r']
  ]],
  ['Privacy', [
    ['Shielded notes (ML-KEM-768 + STARK v2, partial ZK) + private-by-default VeyFS + AONT', 'y', 'LIVE'],
    ['Transparent ledger', 'r'],
    ['Transparent ledger', 'r'],
    ['Transparent ledger', 'r'],
    ['Transparent ledger', 'r'],
    ['Transparent ledger', 'r'],
    ['Optional full zero-knowledge shielding', 'g'],
    ['Public by default (client-side encryption optional)', 'y']
  ]],
  ['Fair launch & premine', [
    ['1B VEY hard cap; 0 premine, 0 insider allocation, 0 dev fee', 'g', 'LIVE'],
    ['21M BTC cap; 0 premine, 0 dev fee', 'g'],
    ['No hard cap; ~72M ETH at launch', 'y'],
    ['No hard cap; ~500M SOL at launch', 'y'],
    ['100B XRP created at genesis', 'r'],
    ['100B XLM created at genesis (later burned to ~50B)', 'r'],
    ['21M ZEC cap, 0 premine; block reward dev fund', 'g'],
    ['Large founder / investor / treasury allocations', 'y']
  ]],
  ['Consensus & block time', [
    ['Memory-bound CPU PoW (qv-ram-v1); 10 s target', '', 'LIVE'],
    ['SHA-256 ASIC PoW; ~10 min', ''],
    ['Proof of Stake; 12 s slots', ''],
    ['Proof of Stake (Alpenglow); ~0.2 s slots', 'g'],
    ['UNL Consensus; 3-5 s finality', 'g'],
    ['Stellar Consensus Protocol (SCP); ~5 s', 'g'],
    ['Equihash PoW; 75 s (NU7)', ''],
    ['PoRep/PoSt (Filecoin) / SPoRA (Arweave)', '']
  ]],
  ['On-chain footprint for 1 GB data', [
    ['80 bytes on L1 (HoloBoundaryAnchor + RLNC + AONT + HSRS v1)', 'g', 'LIVE'],
    ['Not designed for 1 GB on-chain (high fee / block limit)', 'r'],
    ['Prohibitively expensive on L1; blobs are temporary (~18 days)', 'r'],
    ['Not designed for 1 GB on-chain state', 'r'],
    ['Memo-sized metadata only', 'r'],
    ['Memo-sized metadata only', 'r'],
    ['Encrypted memos only (~512 B)', 'r'],
    ['Purpose-built decentralized storage networks', 'g']
  ]],
  ['Native decentralized domains', [
    ['.vey PQ domains + HoloGate (#vey://) 2-of-3 quorum resolution', 'g', 'LIVE'],
    ['None built in', ''],
    ['ENS (third-party smart contract)', 'g'],
    ['SNS .sol (third-party program)', 'g'],
    ['Third-party naming services only', 'y'],
    ['Federation addresses (off-chain DNS)', 'y'],
    ['None built in', ''],
    ['ArNS (Arweave app) / none native on Filecoin', 'y']
  ]],
  ['Cross-chain tools', [
    ['12-chain suite: OmniLens, OmniNotary, HoloVault, Dual-Hash OmniSwap, OmniPay (swaps/cards preview)', 'y', 'PREVIEW'],
    ['HTLCs / external bridges only', 'y'],
    ['Huge third-party bridge ecosystem', 'g'],
    ['Wormhole / third-party bridges', 'g'],
    ['XRPL EVM sidechain & third-party bridges', 'y'],
    ['Anchors & Soroban bridges', 'y'],
    ['External bridges / Maya / NEAR intents', 'y'],
    ['Storage bridge / cross-chain gateways', 'y']
  ]],
  ['Who can run a node', [
    ['Any PC (CPU mining, background mode, WebRTC mesh); Mobile PWA/APK', 'g', 'LIVE'],
    ['Anyone can verify; mining requires ASICs', 'y'],
    ['Anyone can verify; validating needs 32 ETH', 'y'],
    ['High-spec server hardware for validators', 'r'],
    ['Anyone can run a node; UNL validators curated', 'y'],
    ['Anyone can run a node; Tier-1 quorums curated', 'y'],
    ['Anyone can verify; mining uses ASICs', 'y'],
    ['Specialized storage/GPU rigs (Filecoin) or large disks (Arweave)', 'y']
  ]],
  ['External security audit', [
    ['Not done yet (29 Rust crates pass internal tests; start small)', 'r', 'EARLY'],
    ['Quarkslab audit (2025) + 17 years public review', 'g'],
    ['Many independent audits', 'g'],
    ['Many independent audits', 'g'],
    ['Multiple audits + 12+ years operation', 'g'],
    ['Multiple audits + 11+ years operation', 'g'],
    ['Multiple cryptographic & protocol audits', 'g'],
    ['Multiple protocol audits', 'g']
  ]],
  ['Ecosystem maturity & liquidity', [
    ['Very young (launched 12 Dec 2026); $0-capital P2P discovery, no CEX listing yet', 'r', 'EARLY'],
    ['Since 2009; deepest global liquidity', 'g'],
    ['Since 2015; largest smart-contract ecosystem', 'g'],
    ['Since 2020; high-throughput DeFi & consumer apps', 'g'],
    ['Since 2012; institutional payment rails & deep liquidity', 'g'],
    ['Since 2014; established remittance & stablecoin rails', 'g'],
    ['Since 2016; battle-tested zero-knowledge pioneer', 'g'],
    ['Established decentralized storage ecosystems', 'g']
  ]]
];
const CMP_TAG_TONE = {LIVE: 'cg', EARLY: 'cy', PREVIEW: 'cy'};
const CMP_SOURCES = [
  ['Veylon Whitepaper v3.0.13', 'whitepaper.html'],
  ['Veylon live genesis & explorer', 'explorer.html'],
  ['Bitcoin: BIP-360 & Core audit', 'https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki'],
  ['Ethereum: roadmap & PeerDAS', 'https://ethereum.org/en/roadmap/'],
  ['Solana: Alpenglow & docs', 'https://solana.com/docs'],
  ['XRP Ledger: documentation', 'https://xrpl.org/docs'],
  ['Stellar: SCP documentation', 'https://developers.stellar.org/'],
  ['Zcash: NU7 & PQ testnet', 'https://z.cash/'],
  ['Filecoin & Arweave docs', 'https://docs.filecoin.io/']
];
function veyCompare(box) {
  const esc = s => String(s).replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
  const cls = i => i === 0 ? 'me' : (i === 1 ? 'sel' : '');
  const cell = ([text, tone, tag], i) => `<td data-n="${i}" class="${cls(i)}"><span class="${tone ? 'c' + tone : ''}">${esc(text)}</span>${tag ? `<br><span class="tg ${CMP_TAG_TONE[tag] || ''}">${tag}</span>` : ''}</td>`;
  box.innerHTML = `<div class="cmp-pick"><label for="cmp-sel">Compare with</label><select id="cmp-sel">${CMP_NETS.slice(1).map((n, i) => `<option value="${i + 1}">${n}</option>`).join('')}</select></div>
    <div class="cmpbox"><table class="cmp"><thead><tr><th><span class="vh">Topic</span></th>${CMP_NETS.map((n, i) => `<th scope="col" data-n="${i}" class="${cls(i)}">${n}</th>`).join('')}</tr></thead>
    <tbody>${CMP_ROWS.map(([label, cells]) => `<tr><th scope="row">${label}</th>${cells.map(cell).join('')}</tr>`).join('')}</tbody></table></div>
    <p class="cmp-note"><span class="cg">Green</span>: a strength. <span class="cy">Amber</span>: partial or with a caveat. <span class="cr">Red</span>: a weakness. Checked ${CMP_DATE}; networks evolve, so verify figures against each project's official documentation. No claim here is about price or returns.</p>
    <details class="cmp-note"><summary>Sources</summary><p>${CMP_SOURCES.map(([t, u]) => `<a href="${u}" rel="noopener noreferrer">${t}</a>`).join(' &middot; ')}</p></details>`;
  const sel = box.querySelector('#cmp-sel');
  sel.onchange = () => box.querySelectorAll('[data-n]').forEach(e => { if (e.dataset.n !== '0') e.classList.toggle('sel', e.dataset.n === sel.value); });
}
