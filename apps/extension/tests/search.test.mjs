import test from 'node:test';
import assert from 'node:assert/strict';
import { LoginStream } from '../src/search.js';
import { BrowserPage } from '../src/browser.js';

function setup(retain = false) {
  const controller = new AbortController();
  let checked = 0, freed = 0, calls = 0, closed = 0;
  const connection = { request: async () => ({status: 'matches', page: {number: ++calls}}), close: () => closed++ };
  const search = {
    request: () => '{}', free: () => freed++,
    accept_page: page => {
      const {number} = JSON.parse(page);
      return JSON.stringify(number === 1 ? null : { items: [number], total: 2 });
    }
  };
  const siteIcons = {capture: async () => null};
  const stream = new LoginStream(connection, search, {
    assertCurrent: async () => { checked++; }, usage: async () => ({free: () => freed++}),
    signal: controller.signal, siteIcons, retain
  });
  return { stream, connection, controller, siteIcons, stats: () => ({ freed, calls, closed, checked }) };
}
test('the first ranked page is usable before icons and later pages, with checks around every request', async () => {
  const env = setup(), updates = [];
  const first = await env.stream.page();
  assert.deepEqual(first, { items: [2], total: 2 });
  assert.deepEqual(env.stats(), {freed: 0, calls: 2, closed: 0, checked: 4});
  await env.stream.background(first, page => updates.push(page.items), assert.fail);
  assert.deepEqual(updates, [[3]]);
  assert.deepEqual(env.stats(), {freed: 2, calls: 3, closed: 0, checked: 6});
});
test('parking twice pauses unfinished pages until activation and retains the directory until invalidation', async () => {
  const env = setup(true);
  const first = await env.stream.page();
  await env.stream.pause();
  const updates = [];
  const done = env.stream.background(first, page => updates.push(page.items), assert.fail);
  await env.stream.pause();
  await Promise.resolve();
  assert.equal(env.stats().calls, 2);
  env.stream.resume();
  await done;
  assert.deepEqual(updates, [[3]]);
  assert.equal(env.stats().calls, 3);
  assert.equal(env.stats().freed, 1, 'only the usage snapshot is released');
  env.controller.abort();
  assert.equal(env.stats().freed, 2, 'the directory is released with the document');
});

test('a foreground fill takes priority over pending icon capture and invalidates its grant', async () => {
  const env = setup();
  let release;
  env.siteIcons.capture = () => new Promise(resolve => { release = resolve; });
  const first = await env.stream.page();
  const done = env.stream.background(first, assert.fail, assert.fail);
  await env.stream.pause();
  assert.equal(env.stats().calls, 2);
  env.controller.abort();
  release({host: null});
  await assert.rejects(done, {name:'AbortError'});
  assert.deepEqual(env.stats(), {freed: 2, calls: 2, closed: 0, checked: 4});
});
test('a failed later page cannot be published or retried', async () => {
  const env = setup(), failure = new Error('transport stopped');
  const first = await env.stream.page();
  let requests = 0;
  env.connection.request = async () => { requests++; throw failure; };
  await assert.rejects(env.stream.background(first, assert.fail, assert.fail), error => error === failure);
  assert.equal(requests, 1);
  assert.equal(env.stats().freed, 2);
});
test('navigation abort before reply acceptance releases the in-flight channel', async () => {
  const env = setup(), failure = new Error('page changed');
  env.connection.request = async () => { env.controller.abort(failure); return {status:'matches',page:{}}; };
  await assert.rejects(env.stream.page(), error => error === failure);
  assert.equal(env.stats().closed, 1);
  assert.equal(env.stats().freed, 1);
});
test('navigation observer ignores other tabs/frames and detaches all listeners', () => {
  const event = () => { const listeners = new Set(); return { addListener: fn => listeners.add(fn), removeListener: fn => listeners.delete(fn), emit: value => { for (const fn of listeners) fn(value); }, size: () => listeners.size }; };
  const navigations = Array.from({ length: 4 }, event), removed = event(); let changes = 0;
  const chrome = { webNavigation: { onBeforeNavigate: navigations[0], onCommitted: navigations[1], onHistoryStateUpdated: navigations[2], onReferenceFragmentUpdated: navigations[3] }, tabs: { onRemoved: removed } };
  const page = new BrowserPage(chrome, () => {});
  const stop = page.watch({ tabId: 1, frame: { frameId: 2 } }, () => changes++);
  navigations[0].emit({ tabId: 3, frameId: 0 }); navigations[1].emit({ tabId: 1, frameId: 7 }); assert.equal(changes, 0);
  navigations[2].emit({ tabId: 1, frameId: 0 }); assert.equal(changes, 1);
  removed.emit(1); assert.equal(changes, 2);
  stop(); for (const event of [...navigations, removed]) assert.equal(event.size(), 0);
});

test('popup resumes subsequent pages after a foreground action consumes the icon grant', async () => {
  const env = setup();
  const first = await env.stream.page();
  const captured = Promise.withResolvers();
  env.siteIcons.capture = () => captured.promise;
  const updates = [];
  const done = env.stream.background(first, page => updates.push(page.items), assert.fail);
  await env.stream.pause();
  captured.resolve({host: null});
  await Promise.resolve();
  assert.equal(env.stats().calls, 2);
  env.connection.lastRequest = {};
  env.siteIcons.capture = async () => null;
  env.stream.resume();
  await done;
  assert.deepEqual(updates, [[3]]);
  assert.equal(env.stats().calls, 3);
});

test('foreground waits for exactly the pending exchange before taking the native connection', async () => {
  const env = setup();
  const first = await env.stream.page();
  const pending = Promise.withResolvers(), sent = Promise.withResolvers();
  env.siteIcons.capture = async () => ({host:null});
  env.connection.request = request => {
    assert.equal(request.method, 'site_icons');
    sent.resolve();
    return pending.promise;
  };
  const done = env.stream.background(first, assert.fail, () => {});
  await sent.promise;
  let acquired = false;
  const ready = env.stream.pause().then(() => { acquired = true; });
  await Promise.resolve();
  assert.equal(acquired, false);
  pending.resolve({status:'site_icons',icons:{}});
  await ready;
  assert.equal(acquired, true);
  env.controller.abort();
  await assert.rejects(done, {name:'AbortError'});
  assert.equal(env.stats().closed, 0);
});
