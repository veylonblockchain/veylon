// Veylon Launchpad L2 UI Controller (Strict CSP compliant — zero inline handlers)
'use strict';

(function () {
  const NODES = {
    mainnet: [],
    testnet: ['https://veylon-gcp.fthelper.app/testnet']
  };

  const state = {
    network: (sessionStorage.getItem('vey.dev') === '1') && (localStorage.getItem('veylon.transparency.net.v1') || localStorage.getItem('veylon.network') || localStorage.getItem('vey.transparency.net')) === 'testnet' ? 'testnet' : 'mainnet',
    category: 'all',
    mode: 'all',
    sort: 'trending',
    search: '',
    tokens: [],
    king: null,
    activity: [],
    template: 'fair',
    activeTokenId: null,
    activeDetail: null,
    tradeSide: 'buy'
  };

  const $ = (id) => document.getElementById(id);

  function apiBases() {
    const net = document.documentElement.getAttribute('data-network') || state.network;
    if (net !== 'testnet' && window.VeylonMesh && typeof window.VeylonMesh.getCandidates === 'function') {
      const c = window.VeylonMesh.getCandidates('mainnet').filter((u) => !/^http:/.test(u)).slice(0, 6);
      if (c.length) return c;
    }
    return net === 'testnet' ? NODES.testnet : NODES.mainnet;
  }

  function getWallet() {
    const inp = $('lp-wallet-input');
    let v = (inp && inp.value.trim()) || localStorage.getItem('vey.lp.wallet') || '';
    if (!v || v.length < 6) {
      const rand = Math.random().toString(36).slice(2, 10);
      v = 'vey1arena' + rand;
      localStorage.setItem('vey.lp.wallet', v);
      if (inp) inp.value = v;
    }
    return v;
  }

  function fmtNum(n, dec) {
    if (!Number.isFinite(n)) return '0';
    if (Math.abs(n) >= 1e9) return (n / 1e9).toFixed(2) + 'B';
    if (Math.abs(n) >= 1e6) return (n / 1e6).toFixed(2) + 'M';
    if (Math.abs(n) >= 1e3) return (n / 1e3).toFixed(2) + 'K';
    return n.toFixed(dec !== undefined ? dec : 2);
  }

  function fmtPrice(p) {
    if (!Number.isFinite(p) || p <= 0) return 'Direct Utility';
    if (p < 0.0001) return p.toExponential(2) + ' VEY';
    return p.toFixed(6) + ' VEY';
  }

  function shortAddr(a) {
    if (!a || a.length <= 16) return a || '';
    return a.slice(0, 8) + '...' + a.slice(-6);
  }

  function esc(s) {
    return String(s || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function supplyBadgesHtml(t) {
    const out = [];
    if (t.fair_launch_verified) {
      out.push('<span class="lp-badge lp-b-safe">&#x1F6E1;&#xFE0F; Fixed &middot; 0% Rug-Code</span>');
    } else if (!t.mintable) {
      out.push('<span class="lp-badge lp-b-safe">&#x1F512; Fixed Supply</span>');
    } else {
      const cap = t.max_supply ? ' (Cap ' + fmtNum(t.max_supply, 0) + ')' : '';
      out.push('<span class="lp-badge lp-b-mint">&#x26A1; Mintable' + esc(cap) + '</span>');
    }
    if (t.burnable) out.push('<span class="lp-badge lp-b-burn">&#x1F525; Burnable</span>');
    if (t.launch_mode === 'direct') {
      out.push('<span class="lp-badge lp-b-info">Direct Utility</span>');
    } else {
      out.push('<span class="lp-badge lp-b-info">' + esc(t.milestone || 'Bonding Curve') + '</span>');
    }
    if (t.is_king) out.push('<span class="lp-badge lp-b-king">&#x1F451; King</span>');
    return out.join('');
  }

  async function apiJson(path, opts) {
    const bases = apiBases();
    let lastErr = null;
    for (let i = 0; i < bases.length; i++) {
      try {
        const res = await fetch(bases[i] + path, opts);
        if ((res.status === 404 || res.status >= 500) && i + 1 < bases.length) {
          lastErr = new Error('Node unavailable (' + res.status + ')');
          continue;
        }
        const data = await res.json().catch(() => ({ ok: false, error: 'Invalid JSON response' }));
        if (!res.ok || data.ok === false) {
          throw new Error(data.error || 'Request failed (' + res.status + ')');
        }
        return data;
      } catch (e) {
        lastErr = e;
        if (i + 1 >= bases.length) throw e;
      }
    }
    throw lastErr || new Error('All Veylon L2 nodes unreachable');
  }

  async function loadArena() {
    const qs = new URLSearchParams();
    if (state.category !== 'all') qs.set('category', state.category);
    if (state.mode !== 'all') qs.set('mode', state.mode);
    if (state.sort) qs.set('sort', state.sort);
    if (state.search.trim()) qs.set('search', state.search.trim());

    try {
      const data = await apiJson('/api/launchpad/tokens?' + qs.toString());
      state.tokens = data.tokens || [];
      state.king = data.king_of_the_veil || null;
      state.activity = data.recent_activity || [];
      renderStats(data.stats || {});
      renderPulse();
      renderKing();
      renderGrid();
    } catch (err) {
      const g = $('lp-grid');
      if (g) g.innerHTML = '<div class="lp-empty-state"><h3>Connecting to Veylon L2 Node...</h3><p>' + esc(err.message) + '</p></div>';
    }
  }

  function renderStats(s) {
    $('lp-stat-tokens').textContent = String(s.total_tokens || 0);
    $('lp-stat-grad').textContent = String(s.graduated_tokens || 0);
    $('lp-stat-vol').textContent = fmtNum(s.total_volume_vey || 0, 2) + ' VEY';
    $('lp-stat-fees').textContent = fmtNum(s.node_rewards_vey || 0, 2) + ' / ' + fmtNum(s.treasury_fees_vey || 0, 2) + ' VEY';
  }

  function renderPulse() {
    const el = $('lp-pulse-track');
    if (!state.activity.length) {
      el.innerHTML = '<span class="lp-pulse-empty">No live launches yet on this network &mdash; be the first to launch a VeyToken!</span>';
      return;
    }
    el.innerHTML = state.activity.slice(0, 14).map((a) => {
      const verb = a.kind === 'launch' ? 'launched' : a.kind === 'buy' ? 'bought' : a.kind === 'sell' ? 'sold' : a.kind === 'mint' ? 'minted' : a.kind === 'burn' ? 'burned' : 'graduated';
      const amt = a.vey_amount > 0 ? ' (' + fmtNum(a.vey_amount, 2) + ' VEY)' : ' (' + fmtNum(a.token_amount, 0) + ')';
      return '<button type="button" class="lp-pulse-chip ' + esc(a.kind) + '" data-open-id="' + esc(a.token_id) + '">' +
        '<span>' + esc(shortAddr(a.actor)) + '</span> ' + verb + ' <strong>$' + esc(a.ticker) + '</strong>' + esc(amt) +
        '</button>';
    }).join('');
  }

  function renderKing() {
    const box = $('lp-king-body');
    const k = state.king;
    if (!k) {
      box.innerHTML = '<div class="lp-king-empty"><strong>Crown is Open!</strong><p>Launch a Fair Launch token and make the first trade to claim the King of the Veil spotlight.</p></div>';
      box.dataset.openId = '';
      return;
    }
    box.dataset.openId = k.id;
    box.innerHTML =
      '<div class="lp-king-row">' +
        '<div class="lp-king-emoji">' + esc(k.logo_emoji) + '</div>' +
        '<div class="lp-card-title">' +
          '<h3>' + esc(k.name) + ' <span class="lp-ticker">$' + esc(k.ticker) + '</span></h3>' +
          '<div class="lp-card-sub"><span>' + esc(k.vey_domain) + '</span><span>&middot;</span><span>MCap ' + fmtNum(k.market_cap_vey, 1) + ' VEY</span></div>' +
          '<div class="lp-progress-wrap" style="margin-top:8px">' +
            '<div class="lp-progress-bar"><div class="lp-progress-fill" data-pct="' + k.progress_pct.toFixed(1) + '"></div></div>' +
            '<div class="lp-progress-labels"><span>' + k.progress_pct.toFixed(1) + '% to Graduation</span><span>' + fmtNum(k.real_vey_reserve, 1) + ' / 1,000 VEY</span></div>' +
          '</div>' +
        '</div>' +
      '</div>';
    const fill = box.querySelector('.lp-progress-fill');
    if (fill) fill.style.width = Math.min(100, Math.max(2, k.progress_pct)) + '%';
  }

  function renderGrid() {
    const g = $('lp-grid');
    if (!state.tokens.length) {
      g.innerHTML =
        '<div class="lp-empty-state">' +
          '<h3>No tokens match this filter yet</h3>' +
          '<p>Launch a Fair Launch Bonding Curve token or build a Custom Utility token with your own supply, decimals, mint, and burn rules in 30 seconds.</p>' +
          '<button type="button" class="lp-btn lp-btn-primary" id="lp-empty-launch">+ Launch First Token</button>' +
        '</div>';
      const btn = $('lp-empty-launch');
      if (btn) btn.addEventListener('click', openCreateModal);
      return;
    }

    g.innerHTML = state.tokens.map((t) => {
      const pct = t.launch_mode === 'direct' ? 0 : Math.min(100, Math.max(0, t.progress_pct || 0));
      const curveBlock = t.launch_mode === 'direct'
        ? '<div class="lp-progress-labels"><span>Direct Utility Issuance</span><span>Supply: ' + fmtNum(t.total_supply, 0) + ' (dec ' + t.decimals + ')</span></div>'
        : '<div class="lp-progress-wrap">' +
            '<div class="lp-progress-bar"><div class="lp-progress-fill" data-w="' + pct.toFixed(1) + '"></div></div>' +
            '<div class="lp-progress-labels"><span>' + pct.toFixed(1) + '% curve</span><span>' + fmtNum(t.real_vey_reserve, 1) + ' / 1,000 VEY</span></div>' +
          '</div>';

      return '<article class="lp-card' + (t.is_king ? ' is-king' : '') + '" data-open-id="' + esc(t.id) + '">' +
        '<div class="lp-card-head">' +
          '<div class="lp-card-emoji">' + esc(t.logo_emoji) + '</div>' +
          '<div class="lp-card-title">' +
            '<h3>' + esc(t.name) + '</h3>' +
            '<div class="lp-card-sub"><span class="lp-ticker">$' + esc(t.ticker) + '</span><span>&middot;</span><span>' + esc(t.vey_domain) + '</span><span>&middot;</span><span>' + esc(t.category) + '</span></div>' +
          '</div>' +
        '</div>' +
        '<div class="lp-badges">' + supplyBadgesHtml(t) + '</div>' +
        '<p class="lp-card-desc">' + esc(t.description || 'Post-quantum VeyToken anchored on Veylon L1.') + '</p>' +
        curveBlock +
        '<div class="lp-card-metrics">' +
          '<div><span>Price</span><strong>' + esc(fmtPrice(t.current_price_vey)) + '</strong></div>' +
          '<div><span>Market Cap</span><strong>' + (t.market_cap_vey > 0 ? fmtNum(t.market_cap_vey, 1) + ' VEY' : fmtNum(t.total_supply, 0)) + '</strong></div>' +
          '<div><span>Holders / Replies</span><strong>' + t.holders_count + ' / ' + t.comments_count + '</strong></div>' +
        '</div>' +
      '</article>';
    }).join('');

    g.querySelectorAll('.lp-progress-fill[data-w]').forEach((el) => {
      el.style.width = el.dataset.w + '%';
    });
  }

  // CREATE MODAL
  function openCreateModal() {
    $('lp-create-msg').textContent = '';
    $('lp-create-msg').className = 'lp-form-msg';
    $('lp-create-modal').hidden = false;
    updateCreatePreview();
  }

  function closeCreateModal() {
    $('lp-create-modal').hidden = true;
  }

  function setTemplate(tpl) {
    state.template = tpl;
    $('lp-tpl-fair').classList.toggle('active', tpl === 'fair');
    $('lp-tpl-custom').classList.toggle('active', tpl === 'custom');
    $('lp-fair-fields').hidden = tpl !== 'fair';
    $('lp-fair-burn-wrap').hidden = tpl !== 'fair';
    $('lp-custom-fields').hidden = tpl !== 'custom';
    updateCreatePreview();
  }

  function updateCreatePreview() {
    const tkr = ($('lp-in-ticker').value || 'QCAT').trim().toLowerCase().replace(/[^a-z0-9]/g, '') || 'token';
    $('lp-preview-domain').textContent = tkr + '.vey';
    const badges = [];
    if (state.template === 'fair') {
      badges.push('<span class="lp-badge lp-b-safe">&#x1F6E1;&#xFE0F; Fixed &middot; 0% Rug-Code</span>');
      if ($('lp-in-fair-burnable').checked) badges.push('<span class="lp-badge lp-b-burn">&#x1F525; Burnable</span>');
      badges.push('<span class="lp-badge lp-b-info">60s Anti-Sniper (2% Cap)</span>');
    } else {
      const mintable = $('lp-in-mintable').checked;
      const burnable = $('lp-in-custom-burnable').checked;
      const mode = $('lp-in-launch-mode').value;
      const cap = $('lp-in-max-supply').value;
      $('lp-max-supply-wrap').hidden = !mintable;
      if (mintable) {
        badges.push('<span class="lp-badge lp-b-mint">&#x26A1; Mintable' + (cap ? ' (Cap ' + fmtNum(Number(cap), 0) + ')' : '') + '</span>');
      } else {
        badges.push('<span class="lp-badge lp-b-safe">&#x1F512; Fixed Supply</span>');
      }
      if (burnable) badges.push('<span class="lp-badge lp-b-burn">&#x1F525; Burnable</span>');
      badges.push('<span class="lp-badge lp-b-info">' + (mode === 'direct' ? 'Direct Utility' : 'Bonding Curve') + '</span>');
    }
    badges.push('<span class="lp-badge lp-b-info">80B L1 Birth Anchor</span>');
    $('lp-preview-badges').innerHTML = badges.join('');
  }

  async function submitCreate(e) {
    e.preventDefault();
    const msg = $('lp-create-msg');
    msg.className = 'lp-form-msg';
    msg.textContent = 'Anchoring 80-byte birth certificate on L2...';

    const payload = {
      name: $('lp-in-name').value.trim(),
      ticker: $('lp-in-ticker').value.trim().toUpperCase(),
      category: $('lp-in-category').value,
      description: $('lp-in-desc').value.trim(),
      creator: getWallet(),
      logo_emoji: $('lp-in-emoji').value.trim() || '🚀'
    };

    if (state.template === 'fair') {
      payload.total_supply = Number($('lp-in-fair-supply').value) || 1000000000;
      payload.decimals = 6;
      payload.mintable = false;
      payload.burnable = $('lp-in-fair-burnable').checked;
      payload.launch_mode = 'bonding_curve';
      const initBuy = Number($('lp-in-init-buy').value) || 0;
      if (initBuy > 0) payload.initial_buy_vey = initBuy;
    } else {
      payload.total_supply = Number($('lp-in-custom-supply').value) || 21000000;
      payload.decimals = Number($('lp-in-decimals').value);
      payload.mintable = $('lp-in-mintable').checked;
      payload.burnable = $('lp-in-custom-burnable').checked;
      payload.launch_mode = $('lp-in-launch-mode').value;
      const capVal = Number($('lp-in-max-supply').value);
      if (payload.mintable && capVal > 0) payload.max_supply = capVal;
    }

    try {
      const res = await apiJson('/api/launchpad/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      closeCreateModal();
      $('lp-create-form').reset();
      await loadArena();
      if (res.token && res.token.id) openDetailModal(res.token.id);
    } catch (err) {
      msg.className = 'lp-form-msg err';
      msg.textContent = err.message;
    }
  }

  // DETAIL MODAL
  async function openDetailModal(id) {
    state.activeTokenId = id;
    $('lp-trade-msg').textContent = '';
    $('lp-mint-msg').textContent = '';
    $('lp-burn-msg').textContent = '';
    $('lp-detail-modal').hidden = false;
    await refreshDetail();
  }

  function closeDetailModal() {
    $('lp-detail-modal').hidden = true;
    state.activeTokenId = null;
  }

  async function refreshDetail() {
    if (!state.activeTokenId) return;
    try {
      const data = await apiJson('/api/launchpad/token/' + encodeURIComponent(state.activeTokenId));
      state.activeDetail = data;
      renderDetail(data);
    } catch (err) {
      $('lp-trade-msg').className = 'lp-form-msg err';
      $('lp-trade-msg').textContent = err.message;
    }
  }

  function renderChart(points) {
    const el = $('lp-det-chart');
    if (!points || points.length < 2) {
      el.innerHTML = '<svg viewBox="0 0 400 140" preserveAspectRatio="none"><line x1="16" y1="90" x2="384" y2="90" stroke="#2dd4bf" stroke-width="2" stroke-dasharray="4 4"/><text x="200" y="66" fill="#94a3b8" font-size="12" text-anchor="middle">Bonding curve ready — make the first trade to plot live price</text></svg>';
      return;
    }
    const vals = points.map((p) => p.price_vey);
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min || min || 1;
    const coords = points.map((p, i) => {
      const x = 14 + (i / (points.length - 1)) * 372;
      const y = 122 - ((p.price_vey - min) / span) * 96;
      return [x.toFixed(1), y.toFixed(1)];
    });
    const poly = coords.map((c) => c.join(',')).join(' ');
    const area = '14,132 ' + poly + ' 386,132';
    el.innerHTML =
      '<svg viewBox="0 0 400 140" preserveAspectRatio="none">' +
        '<defs><linearGradient id="lpGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#2dd4bf" stop-opacity="0.35"/>' +
          '<stop offset="100%" stop-color="#2dd4bf" stop-opacity="0.0"/>' +
        '</linearGradient></defs>' +
        '<polygon points="' + area + '" fill="url(#lpGrad)"/>' +
        '<polyline points="' + poly + '" fill="none" stroke="#2dd4bf" stroke-width="2.6" stroke-linejoin="round"/>' +
      '</svg>';
  }

  function renderDetail(data) {
    const s = data.summary;
    const t = data.token;
    const me = getWallet();
    const myBal = (t.holders && t.holders[me]) || 0;

    $('lp-det-emoji').textContent = t.logo_emoji;
    $('lp-det-name').textContent = t.name;
    $('lp-det-ticker').textContent = '$' + t.ticker;
    $('lp-det-cat').textContent = t.category;
    $('lp-det-badges').innerHTML = supplyBadgesHtml(s);
    $('lp-det-desc').textContent = t.description || 'Post-quantum VeyToken anchored on Veylon L1.';
    $('lp-det-domain-link').textContent = 'Open ' + t.vey_domain;
    $('lp-det-domain-link').href = './tools.html?domain=' + encodeURIComponent(t.vey_domain);

    const isDirect = t.launch_mode === 'direct';
    $('lp-det-curve-box').hidden = isDirect;
    $('lp-trade-card').hidden = isDirect;
    $('lp-direct-card').hidden = !isDirect;
    $('lp-det-my-bal').textContent = fmtNum(myBal, 2) + ' ' + t.ticker;
    $('lp-det-my-bal-direct').textContent = fmtNum(myBal, 2) + ' ' + t.ticker;

    if (!isDirect) {
      $('lp-det-price').textContent = fmtPrice(t.current_price_vey);
      $('lp-det-mcap').textContent = fmtNum(t.market_cap_vey, 2) + ' VEY';
      $('lp-det-reserve').textContent = fmtNum(t.real_vey_reserve, 2) + ' / ' + fmtNum(t.graduation_target_vey, 0) + ' VEY';
      $('lp-det-milestone').textContent = s.milestone;
      $('lp-det-progress-fill').style.width = Math.min(100, s.progress_pct).toFixed(1) + '%';
      $('lp-det-progress-pct').textContent = s.progress_pct.toFixed(1) + '% to Graduation';
      renderChart(t.price_history);

      const sniper = $('lp-det-sniper');
      if (s.anti_sniper_active) {
        sniper.hidden = false;
        sniper.textContent = 'Fair Launch Anti-Sniper Active: max 2% per wallet (' + s.anti_sniper_remaining_secs + 's left)';
      } else {
        sniper.hidden = true;
      }
      updateTradeEstimate();
    }

    // Mint & Burn cards
    $('lp-mint-card').hidden = !t.mintable;
    if (t.mintable && !$('lp-mint-to').value) $('lp-mint-to').value = me;
    $('lp-burn-card').hidden = !t.burnable;

    // Counts & Lists
    $('lp-cnt-cmt').textContent = String((t.comments || []).length);
    $('lp-cnt-trd').textContent = String((t.trades || []).length + (t.supply_events || []).length);
    $('lp-cnt-hld').textContent = String((data.holders_ranked || []).length);

    $('lp-cmt-list').innerHTML = (t.comments || []).length
      ? t.comments.map((c) => '<div class="lp-list-item"><div class="lp-list-item-head"><strong>' + esc(shortAddr(c.author)) + '</strong><span>' + new Date(c.ts_ms).toLocaleTimeString() + '</span></div><div>' + esc(c.text) + '</div></div>').join('')
      : '<div class="lp-list-item">No comments yet. Start the conversation!</div>';

    const events = [
      ...(t.trades || []).map((tr) => ({ ts: tr.ts_ms, html: '<div class="lp-list-item"><div class="lp-list-item-head"><strong>' + esc(tr.side.toUpperCase()) + ' &middot; ' + esc(shortAddr(tr.trader)) + '</strong><span>' + fmtNum(tr.vey_amount, 3) + ' VEY</span></div><div>' + fmtNum(tr.token_amount, 2) + ' ' + esc(t.ticker) + ' (fee ' + fmtNum(tr.fee_vey, 4) + ' VEY)</div></div>' })),
      ...(t.supply_events || []).map((ev) => ({ ts: ev.ts_ms, html: '<div class="lp-list-item"><div class="lp-list-item-head"><strong>' + esc(ev.kind.toUpperCase()) + ' &middot; ' + esc(shortAddr(ev.actor)) + '</strong><span>' + fmtNum(ev.amount, 2) + ' ' + esc(t.ticker) + '</span></div><div>New supply: ' + fmtNum(ev.new_total_supply, 2) + '</div></div>' }))
    ].sort((a, b) => b.ts - a.ts);
    $('lp-trd-list').innerHTML = events.length ? events.map((e) => e.html).join('') : '<div class="lp-list-item">No trades or supply events yet.</div>';

    $('lp-hld-list').innerHTML = (data.holders_ranked || []).length
      ? data.holders_ranked.map((h) => '<div class="lp-list-item"><div class="lp-list-item-head"><strong>' + esc(shortAddr(h.address)) + '</strong><span>' + Number(h.pct).toFixed(2) + '%</span></div><div>' + fmtNum(h.balance, 2) + ' ' + esc(t.ticker) + '</div></div>').join('')
      : '<div class="lp-list-item">No holders yet.</div>';

    $('lp-det-tech').innerHTML =
      '<div><strong>Token ID:</strong> ' + esc(t.id) + '</div>' +
      '<div><strong>80-Byte L1 Birth Anchor (BLAKE3):</strong> ' + esc(t.anchor_hash) + '</div>' +
      '<div><strong>Creator:</strong> ' + esc(t.creator) + '</div>' +
      '<div><strong>Total Supply / Decimals:</strong> ' + fmtNum(t.total_supply, 2) + ' / ' + t.decimals + '</div>' +
      '<div><strong>Virtual Reserves (V / T):</strong> ' + fmtNum(t.virtual_vey_reserve, 2) + ' VEY / ' + fmtNum(t.virtual_token_reserve, 0) + ' ' + esc(t.ticker) + '</div>' +
      '<div><strong>Protocol Fees (proposed 60% Nodes / 40% Treasury, not decided):</strong> ' + fmtNum(t.node_rewards_vey, 4) + ' / ' + fmtNum(t.treasury_fees_vey, 4) + ' VEY</div>';
  }

  function updateTradeEstimate() {
    if (!state.activeDetail) return;
    const t = state.activeDetail.token;
    const amt = Number($('lp-trade-amt').value) || 0;
    const estEl = $('lp-trade-est');
    if (amt <= 0 || t.launch_mode === 'direct') {
      estEl.textContent = '0';
      return;
    }
    if (state.tradeSide === 'buy') {
      const netV = amt * 0.99;
      const newV = t.virtual_vey_reserve + netV;
      const newT = t.k_constant / newV;
      const out = Math.max(0, t.virtual_token_reserve - newT);
      estEl.textContent = fmtNum(out, 2) + ' ' + t.ticker;
    } else {
      const newT = t.virtual_token_reserve + amt;
      const newV = t.k_constant / newT;
      const gross = Math.max(0, Math.min(t.real_vey_reserve, t.virtual_vey_reserve - newV));
      estEl.textContent = fmtNum(gross * 0.99, 4) + ' VEY';
    }
  }

  async function executeTrade() {
    if (!state.activeDetail) return;
    const msg = $('lp-trade-msg');
    msg.className = 'lp-form-msg';
    msg.textContent = 'Executing bonding curve trade...';
    const amt = Number($('lp-trade-amt').value) || 0;
    const wallet = getWallet();

    try {
      if (state.tradeSide === 'buy') {
        await apiJson('/api/launchpad/buy', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token_id: state.activeTokenId, buyer: wallet, vey_amount: amt })
        });
        msg.textContent = 'Buy executed on L2 bonding curve!';
      } else {
        await apiJson('/api/launchpad/sell', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token_id: state.activeTokenId, seller: wallet, token_amount: amt })
        });
        msg.textContent = 'Sell executed on L2 bonding curve!';
      }
      await Promise.all([refreshDetail(), loadArena()]);
    } catch (err) {
      msg.className = 'lp-form-msg err';
      msg.textContent = err.message;
    }
  }

  async function executeMint() {
    const msg = $('lp-mint-msg');
    msg.className = 'lp-form-msg';
    msg.textContent = 'Minting supply...';
    try {
      await apiJson('/api/launchpad/mint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token_id: state.activeTokenId,
          creator: getWallet(),
          to: $('lp-mint-to').value.trim() || getWallet(),
          amount: Number($('lp-mint-amt').value) || 0
        })
      });
      msg.textContent = 'Minted successfully!';
      await Promise.all([refreshDetail(), loadArena()]);
    } catch (err) {
      msg.className = 'lp-form-msg err';
      msg.textContent = err.message;
    }
  }

  async function executeBurn() {
    const msg = $('lp-burn-msg');
    msg.className = 'lp-form-msg';
    msg.textContent = 'Burning tokens permanently...';
    try {
      await apiJson('/api/launchpad/burn', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token_id: state.activeTokenId,
          holder: getWallet(),
          amount: Number($('lp-burn-amt').value) || 0
        })
      });
      msg.textContent = 'Burned permanently!';
      await Promise.all([refreshDetail(), loadArena()]);
    } catch (err) {
      msg.className = 'lp-form-msg err';
      msg.textContent = err.message;
    }
  }

  async function postComment(e) {
    e.preventDefault();
    const inp = $('lp-cmt-input');
    const text = inp.value.trim();
    if (!text) return;
    try {
      await apiJson('/api/launchpad/comment', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token_id: state.activeTokenId, author: getWallet(), text })
      });
      inp.value = '';
      await refreshDetail();
    } catch (err) {
      $('lp-trade-msg').className = 'lp-form-msg err';
      $('lp-trade-msg').textContent = err.message;
    }
  }

  function wireEvents() {
    const wInp = $('lp-wallet-input');
    if (wInp) {
      wInp.value = localStorage.getItem('vey.lp.wallet') || getWallet();
      wInp.addEventListener('change', () => {
        if (wInp.value.trim().length >= 6) localStorage.setItem('vey.lp.wallet', wInp.value.trim());
        if (state.activeTokenId) refreshDetail();
      });
    }

    $('lp-open-create').addEventListener('click', openCreateModal);
    $('lp-create-close').addEventListener('click', closeCreateModal);
    $('lp-create-cancel').addEventListener('click', closeCreateModal);
    $('lp-tpl-fair').addEventListener('click', () => setTemplate('fair'));
    $('lp-tpl-custom').addEventListener('click', () => setTemplate('custom'));
    $('lp-create-form').addEventListener('submit', submitCreate);

    ['lp-in-ticker', 'lp-in-fair-burnable', 'lp-in-mintable', 'lp-in-custom-burnable', 'lp-in-launch-mode', 'lp-in-max-supply'].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener('input', updateCreatePreview);
      if (el) el.addEventListener('change', updateCreatePreview);
    });

    $('lp-emoji-picks').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-em]');
      if (b) $('lp-in-emoji').value = b.dataset.em;
    });

    $('lp-cat-pills').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-cat]');
      if (!b) return;
      state.category = b.dataset.cat;
      $('lp-cat-pills').querySelectorAll('.lp-pill').forEach((x) => x.classList.toggle('active', x === b));
      loadArena();
    });

    $('lp-sort-tabs').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-sort]');
      if (!b) return;
      state.sort = b.dataset.sort;
      $('lp-sort-tabs').querySelectorAll('.lp-sort').forEach((x) => x.classList.toggle('active', x === b));
      loadArena();
    });

    $('lp-mode-filter').addEventListener('change', (e) => {
      state.mode = e.target.value;
      loadArena();
    });

    let searchTimer = null;
    $('lp-search').addEventListener('input', (e) => {
      state.search = e.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadArena, 220);
    });

    $('lp-refresh-btn').addEventListener('click', loadArena);

    document.addEventListener('click', (e) => {
      const openEl = e.target.closest('[data-open-id]');
      if (openEl && openEl.dataset.openId) openDetailModal(openEl.dataset.openId);
    });

    $('lp-det-close').addEventListener('click', closeDetailModal);
    $('lp-det-share-btn').addEventListener('click', () => {
      const url = location.origin + location.pathname + '?token=' + encodeURIComponent(state.activeTokenId || '');
      if (navigator.clipboard) navigator.clipboard.writeText(url).catch(() => {});
      $('lp-det-share-btn').textContent = 'Copied!';
      setTimeout(() => { $('lp-det-share-btn').textContent = 'Copy Share Link'; }, 1600);
    });

    $('lp-det-subtabs').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-sub]');
      if (!b) return;
      const sub = b.dataset.sub;
      $('lp-det-subtabs').querySelectorAll('.lp-subtab').forEach((x) => x.classList.toggle('active', x === b));
      ['comments', 'trades', 'holders'].forEach((k) => { $('lp-sub-' + k).hidden = k !== sub; });
    });

    $('lp-side-toggle').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-side]');
      if (!b) return;
      state.tradeSide = b.dataset.side;
      $('lp-side-toggle').querySelectorAll('.lp-side-btn').forEach((x) => x.classList.toggle('active', x === b));
      const isBuy = state.tradeSide === 'buy';
      $('lp-buy-presets').hidden = !isBuy;
      $('lp-sell-presets').hidden = isBuy;
      $('lp-trade-amt-label').textContent = isBuy ? 'Amount (VEY)' : 'Amount (Tokens)';
      const subBtn = $('lp-trade-submit');
      subBtn.textContent = isBuy ? 'Buy Token' : 'Sell Token';
      subBtn.className = 'lp-btn lp-btn-full ' + (isBuy ? 'lp-btn-buy' : 'lp-btn-sell');
      updateTradeEstimate();
    });

    $('lp-buy-presets').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-val]');
      if (b) { $('lp-trade-amt').value = b.dataset.val; updateTradeEstimate(); }
    });

    $('lp-sell-presets').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-pct]');
      if (!b || !state.activeDetail) return;
      const me = getWallet();
      const bal = (state.activeDetail.token.holders && state.activeDetail.token.holders[me]) || 0;
      $('lp-trade-amt').value = (bal * Number(b.dataset.pct) / 100).toFixed(4);
      updateTradeEstimate();
    });

    $('lp-trade-amt').addEventListener('input', updateTradeEstimate);
    $('lp-trade-submit').addEventListener('click', executeTrade);
    $('lp-mint-submit').addEventListener('click', executeMint);
    $('lp-burn-submit').addEventListener('click', executeBurn);
    $('lp-cmt-form').addEventListener('submit', postComment);

    // React when transparency switcher toggles Mainnet / Testnet
    const obs = new MutationObserver(() => {
      const net = document.documentElement.getAttribute('data-network') || 'mainnet';
      if (net !== state.network) {
        state.network = net;
        applyNetworkGate();
        loadArena();
        if (state.activeTokenId) refreshDetail();
      }
    });
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-network'] });
  }

  function applyNetworkGate() {
    const ro = state.network !== 'testnet';
    ['lp-open-create','lp-trade-submit','lp-mint-submit','lp-burn-submit'].forEach(function (id) {
      const el = document.getElementById(id);
      if (el) { el.disabled = ro; el.title = ro ? 'Read-only on the main network. Switch to the test network to try it.' : ''; }
    });
    let bar = document.getElementById('lp-readonly-banner');
    if (ro && !bar) {
      bar = document.createElement('div');
      bar.id = 'lp-readonly-banner';
      bar.setAttribute('role', 'note');
      bar.style.cssText = 'margin:12px 0;padding:12px 16px;border:1px solid #f5b94266;border-radius:10px;background:#f5b9421a;font-size:14px;line-height:1.5';
      bar.textContent = 'Read-only preview. The main network does not settle Launchpad trades with real layer-1 transactions yet, so trading is closed here. Switch to the test network (test coins, no value) to try it.';
      const hero = document.querySelector('.lp-hero');
      if (hero && hero.parentNode) hero.parentNode.insertBefore(bar, hero.nextSibling);
    } else if (!ro && bar) {
      bar.remove();
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireEvents();
    applyNetworkGate();
    loadArena();
    const tid = new URLSearchParams(location.search).get('token');
    if (tid) openDetailModal(tid);
  });
})();
