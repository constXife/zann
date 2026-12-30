// A successful step is a selection hint, never authority. Keep only the last
// opaque ID per tab in worker memory. Worker suspension may end a flow early.
function sameScope(a, b) {
  return a.storage_id === b.storage_id && a.vault_id === b.vault_id && a.generation === b.generation;
}

export function installContinuations(chrome, changed) {
  const entries = new Map();
  const forget = tabId => {
    clearTimeout(entries.get(tabId)?.timer);
    if (entries.delete(tabId)) changed?.(tabId);
  };
  const reset = () => { for (const tab of entries.keys()) forget(tab); };
  chrome.tabs.onRemoved.addListener(forget);
  chrome.permissions.onRemoved.addListener(reset);
  chrome.storage.onChanged.addListener((changes, area) => { if (area === 'local' && changes.identity) reset(); });
  chrome.webNavigation.onCommitted.addListener(({ tabId, frameId, url }) => {
    if (frameId === 0 && entries.has(tabId) && new URL(url).origin !== entries.get(tabId).origin) forget(tabId);
  });
  function exchange({ tabId, origin, server, scope, itemId }) {
    if (itemId !== undefined) {
      clearTimeout(entries.get(tabId)?.timer);
      entries.delete(tabId);
      if (entries.size >= 64) forget(entries.keys().next().value);
      const timer = setTimeout(() => forget(tabId), 120000);
      entries.set(tabId, { origin, server, scope, itemId, timer });
      changed?.(tabId);
      return true;
    }
    const entry = entries.get(tabId);
    if (!entry) return null;
    if (entry.origin === origin && entry.server === server && sameScope(entry.scope, scope)) return entry.itemId;
    forget(tabId);
    return null;
  }
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (message?.type !== 'zann-continuation' || sender.id !== chrome.runtime.id ||
        sender.url !== chrome.runtime.getURL('popup.html') || (sender.tab && sender.frameId !== 0)) return;
    respond(exchange(message));
  });
  return exchange;
}

export function continuation(target, identity, scope, itemId, exchange) {
  return exchange({ type: 'zann-continuation', tabId: target.tabId, origin: new URL(target.top.url).origin,
    server: identity.server, scope, itemId });
}
