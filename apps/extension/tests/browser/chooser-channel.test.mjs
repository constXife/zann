import test from 'node:test';
import { appendFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { fixture, closed, preloaded } from './fixture.mjs';

// Hold the iframe's ancestry reply. Even a completed lookup must stay in
// the worker until Chrome's chooser document is admitted.
function delayAdmission() {
  if (location.protocol !== 'chrome-extension:' || location.pathname !== '/inline.html') return;
  const connect = chrome.runtime.connect.bind(chrome.runtime);
  chrome.runtime.connect = options => {
    const port = connect(options);
    let staging;
    const send = port.postMessage.bind(port);
    port.postMessage = message => {
      if (message.type === 'ancestry' && !staging) globalThis.admit = () => send(message);
      else send(message);
    };
    port.onMessage.addListener(message => {
      if (message.type === 'identify') staging = message.preparation === 'stage';
      if (message.type === 'reset' || message.type === 'park') { delete globalThis.admit; delete globalThis.receivedMatches; delete globalThis.receivedIcons; }
      if (message.type === 'icons') globalThis.receivedIcons = true;
      if (message.type === 'matches') globalThis.receivedMatches = true;
    });
    return port;
  };
}

async function assertParked(frame, height) {
  const owner = await frame.frameElement();
  const state = await owner.evaluate(node => {
    const style = getComputedStyle(node);
    return [node.inert, style.visibility, style.opacity, style.pointerEvents, style.willChange, node.getBoundingClientRect().height];
  });
  await owner.dispose();
  assert.deepEqual(state, [true, 'visible', '0', 'none', 'transform, opacity', height]);
}

function countChannels() {
  const stats = globalThis.stats = { opened: 0, active: 0, ranked: 0 };
  const connect = chrome.runtime.connectNative;
  chrome.runtime.connectNative = name => {
    const port = connect(name);
    stats.opened++;
    stats.active++;
    port.onDisconnect.addListener(() => stats.active--);
    if (globalThis.blockHello) port.onMessage.addListener = () => {};
    return port;
  };
  const get = chrome.storage.local.get.bind(chrome.storage.local);
  chrome.storage.local.get = async key => {
    if (key === 'identity' && globalThis.holdPairing) {
      globalThis.holdPairing = false;
      stats.pairingHeld = true;
      await new Promise(resolve => { globalThis.releasePairing = resolve; });
    }
    const result = await get(key);
    if (key === 'autofillUsage') stats.ranked++;
    return result;
  };
}

async function waitForCounts(worker, expected, timeout = 2500) {
  const end = Date.now() + timeout;
  let stats;
  do {
    stats = await worker.evaluate(() => globalThis.stats);
    if (Object.entries(expected).every(([k, v]) => stats[k] === v)) return;
    await sleep(25);
  } while (Date.now() < end);
  assert.deepEqual(stats, { ...stats, ...expected });
}

test('unpaired dynamic forms preload a single inert chooser without native access', async () => {
  const env = await fixture({ allSuggestions: true });
  const { site, popup, worker } = env;
  try {
    await popup.evaluate(async () => (await import('./sites.js')).syncSites(chrome, navigator.locks));
    await worker.evaluate(countChannels);
    await site.bringToFront();
    await site.route('https://example.test/dynamic', route => route.fulfill({
      contentType: 'text/html',
      body: '<!doctype html><input type="search"><div id="panel"></div>'
    }));
    await site.goto('https://example.test/dynamic', { waitUntil: 'networkidle' });
    const frames = () => site.frames().filter(frame => frame.url().includes('/inline.html#'));
    assert.equal(frames().length, 0);
    await site.evaluate(() => {
      const panel = document.querySelector('#panel');
      panel.hidden = true;
      panel.attachShadow({ mode: 'open' }).innerHTML = '<form><input type="password"></form>';
      document.body.append(document.createElement('span'));
    });
    await sleep(400);
    assert.equal(frames().length, 0);
    await site.evaluate(() => { document.querySelector('#panel').hidden = false; });
    const idle = await preloaded(site);
    await site.evaluate(() => {
      document.body.insertAdjacentHTML('beforeend', '<input autocomplete="one-time-code">');
    });
    await sleep(400);
    assert.equal(frames().length, 1);
    assert.equal(frames()[0], idle);
    assert.equal(await idle.evaluate(() => document.body.hidden && !document.querySelector('.match')), true);
    assert.deepEqual(await worker.evaluate(() => globalThis.stats), { opened: 0, active: 0, ranked: 0 });
  } finally { await env.close(); }
});

test('lookup overlaps admission, cancels cleanly and shares the channel until idle expiry', { timeout: 45000 }, async () => {
  const env = await fixture({ allSuggestions: true, instrument: directory =>
    appendFile(directory + '/native.js', `
      const observe = NativeConnection.prototype.observe;
      NativeConnection.prototype.observe = function (invalidate) {
        observe.call(this, invalidate);
        globalThis.stats.watched = (globalThis.stats.watched || 0) + 1;
      };
    `) });
  const { site, popup, worker } = env;
  try {
    await popup.evaluate(countChannels);
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    assert.equal(await popup.evaluate(() => globalThis.stats.opened), 2,
      'one pairing bootstrap and one shared channel for account status and search');
    await popup.evaluate(async () => {
      const { syncSites, installInTab } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
      await installInTab(chrome, (await chrome.tabs.query({}))[0].id);
    });
    await site.goto('about:blank');
    await worker.evaluate(countChannels);
    await worker.evaluate(() => { globalThis.blockHello = true; });
    await site.addInitScript(delayAdmission);
    await site.bringToFront();
    await site.goto('https://example.test/login');
    const idleFrame = await preloaded(site);
    const owner = await idleFrame.frameElement();
    assert.deepEqual(await owner.evaluate(node => [getComputedStyle(node).visibility, node.inert]), ['hidden', true]);
    await owner.dispose();
    assert.equal(await idleFrame.evaluate(() => Boolean(globalThis.admit || globalThis.receivedMatches)), false);
    assert.deepEqual(await worker.evaluate(() => globalThis.stats), { opened: 1, active: 1, ranked: 0 });
    const focus = async () => {
      await site.evaluate(() => { document.activeElement?.blur(); document.querySelector('form').reset(); });
      await site.locator('[name=username]').click();
      await idleFrame.waitForFunction(() => Boolean(globalThis.admit), null, { timeout: 3000, polling: 30 });
      return idleFrame;
    };
    // Focus joins the held handshake. Escape aborts it even before admission.
    assert.equal(await focus(), idleFrame);
    await waitForCounts(worker, { opened: 1, active: 1 });
    await site.keyboard.press('Escape');
    await closed(site);
    await waitForCounts(worker, { active: 0, ranked: 0 });
    await worker.evaluate(() => { globalThis.blockHello = false; });

    const cancelled = await idleFrame.frameElement();
    assert.deepEqual(await cancelled.evaluate(node => {
      const style = getComputedStyle(node);
      return [node.inert, style.visibility, style.willChange, style.pointerEvents];
    }), [true, 'hidden', 'auto', 'none']);
    await cancelled.dispose();

    const pending = await focus();
    await waitForCounts(worker, { opened: 2, active: 1, ranked: 1 });
    assert.equal(await pending.evaluate(() => Boolean(globalThis.receivedMatches)), false);
    await site.keyboard.press('Escape');
    await closed(site);
    await waitForCounts(worker, { active: 0 });

    const dismissed = await focus();
    await dismissed.evaluate(() => globalThis.admit());
    await dismissed.waitForFunction(() => globalThis.receivedIcons &&
      innerHeight === Math.ceil(document.body.getBoundingClientRect().height));
    await waitForCounts(worker, { watched: 1 });
    const height = await dismissed.evaluate(() => innerHeight);
    await site.keyboard.press('Escape');
    await closed(site);
    await waitForCounts(worker, { opened: 4, active: 2, ranked: 2 });

    await assertParked(dismissed, height);
    await site.evaluate(() => window.dispatchEvent(new Event('resize')));
    await site.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await assertParked(dismissed, height);

    // Both Escape and successful fill retain the same hidden list.
    // Only the request channel expires. No labels are delivered again.
    for (const idle of [false, true]) {
      if (!idle) await worker.evaluate(() => { globalThis.holdPairing = true; });
      const frame = await focus();
      // Neither admission depends on the other. The owner must remain
      // hidden when only one has completed.
      if (!idle) await waitForCounts(worker, { pairingHeld: true });
      await assertParked(frame, height);
      await frame.evaluate(() => globalThis.admit());
      if (!idle) {
        await assertParked(frame, height);
        assert.equal(await frame.locator('.match:enabled').count(), 0);
        await worker.evaluate(() => globalThis.releasePairing());
      }
      const login = frame.locator('.match').first();
      await login.waitFor();
      assert.equal(await frame.evaluate(() => Boolean(globalThis.receivedMatches || globalThis.receivedIcons)), false);
      await waitForCounts(worker, { opened: 4, active: 2 });
      if (idle) await waitForCounts(worker, { active: 1 }, 8000);
      await login.click();
      await closed(site);
      assert.equal(await site.evaluate(() => Boolean(document.querySelector('[name=password]').value)), true);
      await waitForCounts(worker, { opened: idle ? 5 : 4, active: 2 });
    }
    // The daemon expires the unused connection even when the frame stays.
    await waitForCounts(worker, { active: 1 }, 8000);
    const changed = await focus();
    await waitForCounts(worker, { opened: 5, active: 1 });
    await site.evaluate(() => { document.querySelector('[name=username]').autocomplete = 'new-password'; });
    await changed.evaluate(() => globalThis.admit());
    await changed.waitForFunction(() => document.body.hidden && !document.querySelector('.match'), null, { timeout: 3000, polling: 30 });
    assert.equal(await changed.evaluate(() => Boolean(globalThis.receivedMatches)), false);
    await waitForCounts(worker, { active: 0 });
    await site.keyboard.press('Escape');
    await closed(site);
    await site.evaluate(() => { document.querySelector('[name=username]').autocomplete = 'username'; });
    const final = await focus();
    await final.evaluate(() => globalThis.admit());
    await final.waitForFunction(() => globalThis.receivedIcons);
    await waitForCounts(worker, { watched: 2 });
    await site.keyboard.press('Escape');
    await closed(site);
    await waitForCounts(worker, { opened: 8, active: 2 });
    const ranked = await worker.evaluate(() => globalThis.stats.ranked);
    await site.evaluate(() => history.pushState({}, '', '/replacement'));
    await waitForCounts(worker, { opened: 10, active: 2, ranked: ranked + 1 });
    await waitForCounts(worker, { active: 1, ranked: ranked + 1 }, 8000);
    // The first challenge is only for rendering inside a hidden, inert iframe.
    const staged = await preloaded(site);
    await staged.waitForFunction(() => document.body.inert && document.querySelector('.match'), null, { polling: 50 });
    assert.equal(await staged.evaluate(() => Boolean(globalThis.receivedMatches)), false);
    await site.route('https://example.test/create', route => route.fulfill({
      contentType: 'text/html', body: '<!doctype html><input type="password" autocomplete="new-password">'
    }));
    await site.goto('https://example.test/create', { waitUntil: 'networkidle' });
    await preloaded(site);
    await waitForCounts(worker, { opened: 10, active: 0 });
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
