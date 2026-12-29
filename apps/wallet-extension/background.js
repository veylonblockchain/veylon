// The wallet lives in one browser tab of its own. A popup would close as soon as you look elsewhere,
// in the middle of reading what you are about to sign. No permissions are asked for.
const WALLET = chrome.runtime.getURL('wallet/index.html');

async function openWallet() {
  const open = await chrome.runtime.getContexts({contextTypes: ['TAB']});
  const tab = open.find(c => c.documentUrl && c.documentUrl.startsWith(WALLET));
  if (!tab) return chrome.tabs.create({url: WALLET});
  await chrome.tabs.update(tab.tabId, {active: true});
  await chrome.windows.update(tab.windowId, {focused: true});
}

chrome.action.onClicked.addListener(openWallet);
chrome.runtime.onInstalled.addListener(d => { if (d.reason === 'install') openWallet(); });
