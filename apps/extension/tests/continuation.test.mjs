import assert from 'node:assert/strict';
import test from 'node:test';
import { installContinuations, continuation } from '../src/continuation.js';

function setup() {
  const event = () => ({ addListener(fn) { this.emit = fn; } });
  const chrome = {
    tabs: { onRemoved: event() }, permissions: { onRemoved: event() },
    storage: { onChanged: event() }, webNavigation: { onCommitted: event() },
    runtime: { onMessage: event(), id: 'zann', getURL: name => 'chrome-extension://zann/' + name }
  };
  const exchange = installContinuations(chrome);
  const target = { tabId: 7, top: { url: 'https://example.test/start' } };
  const scope = { storage_id: 's', vault_id: 'v', generation: 1 };
  const request = { tabId: 7, origin: 'https://example.test', server: 'server', scope };
  const remember = () => continuation(target, { server: 'server' }, scope, 'account', exchange);
  return { chrome, exchange, remember, request };
}

test('a step hint has bounded lifetime and stays inside its tab, origin, pairing and vault selection', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { chrome, exchange, remember, request } = setup();
  remember();
  assert.equal(exchange({ ...request, tabId: 8 }), null);
  chrome.webNavigation.onCommitted.emit({ frameId: 0, tabId: 7, url: 'https://example.test/password' });
  assert.equal(exchange(request), 'account');
  t.mock.timers.tick(120000);
  assert.equal(exchange(request), null);
  for (const change of [
    { origin: 'https://other.example.test' }, { server: 'other' },
    ...[{ generation: 2 }, { vault_id: 'other' }, { storage_id: 'other' }].map(diff => ({ scope: { ...request.scope, ...diff } }))
  ]) {
    remember();
    assert.equal(exchange({ ...request, ...change }), null);
    assert.equal(exchange(request), null);
  }
  for (const invalidate of [
    () => chrome.webNavigation.onCommitted.emit({ frameId: 0, tabId: 7, url: 'https://elsewhere.test' }),
    () => chrome.tabs.onRemoved.emit(7), () => chrome.permissions.onRemoved.emit(),
    () => chrome.storage.onChanged.emit({ identity: {} }, 'local')
  ]) {
    remember(); invalidate();
    assert.equal(exchange(request), null);
  }
});

test('only a packaged popup may exchange a step hint through runtime messages', () => {
  const { chrome, remember, request } = setup();
  remember();
  const ask = sender => {
    let response;
    chrome.runtime.onMessage.emit({ type: 'zann-continuation', ...request }, sender, value => { response = value; });
    return response;
  };
  const popup = { id: 'zann', url: chrome.runtime.getURL('popup.html') };
  assert.equal(ask({ ...popup, url: request.origin }), undefined);
  assert.equal(ask({ ...popup, id: 'other' }), undefined);
  assert.equal(ask({ ...popup, url: chrome.runtime.getURL('inline.html') }), undefined);
  assert.equal(ask(popup), 'account');
  chrome.tabs.onRemoved.emit(7);
});
