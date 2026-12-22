'use strict';
// Endpoint order for the Explorer: your saved node, then this origin ONLY if it looks like a node (loopback / LAN / explicit port), then the public Mainnet seeds.
// Probing a plain website origin (e.g. GitHub Pages) or a local port that has no node would only add failed requests, so those are skipped there.
const NODE_ORIGIN = /^(127\.|localhost$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\]$)/.test(location.hostname) || (location.port !== '' && !/\.github\.io$/.test(location.hostname));
veyEndpoints = async function () {
  const c = await veyCfg(), out = [], custom = localStorage.getItem(veyRpcKey()); if (custom) out.push(custom.replace(/\/$/, ''));
  if (location.protocol.startsWith('http') && NODE_ORIGIN) out.push(location.origin);
  out.push(...(c.mainnet.endpoints || []));
  if (window.VeylonMesh && typeof window.VeylonMesh.getCandidates === 'function') {
    out.push(...window.VeylonMesh.getCandidates('mainnet', c.mainnet.endpoints || []));
  }
  try { out.push(...(await veyListedNodes())); } catch (_) {}
  return [...new Set(out)];
};
