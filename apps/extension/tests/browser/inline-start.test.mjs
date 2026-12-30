import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, chooser, closed } from './fixture.mjs';

test('slow admission shows cancellable progress and never replays early Enter', { timeout: 60000 }, async () => {
  const env = await fixture({ allSuggestions: true, countReleases: true });
  const { site, popup, worker } = env;
  try {
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    await popup.evaluate(async () => {
      const { syncSites } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
    });
    // Activating the original login tab also starts discovery. Leave it
    // before installing the gate so only the intended document can claim it.
    await site.goto('about:blank');
    await site.bringToFront();
    const field = site.locator('[name=username]');
    // Hold the first native hello on the new document, including preload.
    await worker.evaluate(() => {
      const deliver = globalThis.__nativeDeliver;
      globalThis.__nativeDeliver = (id, packet) => {
        globalThis.__nativeDeliver = deliver;
        globalThis.releaseHello = () => deliver(id, packet);
      };
    });
    await site.goto('https://example.test/login');
    await field.click();
    const pending = await chooser(site);
    await pending.locator('#loading').waitFor({ state: 'visible', timeout: 3000 });
    assert.equal(await pending.locator('#status').textContent(), '');
    assert.equal(await pending.locator('.match').count(), 0);
    await field.press('Enter');
    await field.press('Escape'); await closed(site);
    await field.click();
    const fresh = await chooser(site);
    await worker.evaluate(() => globalThis.releaseHello());
    await fresh.locator('.match').first().waitFor();
    assert.equal(await fresh.locator('.match').count(), 2);
    assert.equal(await fresh.locator('#loading').isVisible(), false);
    assert.equal(await field.inputValue(), '');
    assert.equal(await worker.evaluate(() => globalThis.releaseCount), 0);
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});

test('a late dismissal for the previous input cannot hide the new OTP chooser', { timeout: 60000 }, async () => {
  const env = await fixture({ allSuggestions: true });
  const { site, popup, worker } = env;
  try {
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    await popup.evaluate(async () => {
      const { syncSites } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
    });
    await worker.evaluate(() => {
      chrome.runtime.onConnect.addListener(port => {
        if (port.name !== 'zann-field') return;
        let previous;
        port.onMessage.addListener(message => {
          if (message.type !== 'open') return;
          // Simulate the earlier iframe's disconnect arriving after focus moved.
          if (previous !== undefined) port.postMessage({ type: 'hide', request: previous });
          previous = message.request;
        });
      });
    });
    await site.bringToFront(); await site.reload();
    await site.locator('[name=password]').click();
    const first = await chooser(site);
    await first.locator('.match').first().waitFor();
    await site.locator('[name=otp]').click();
    const frame = await chooser(site);
    assert.equal(frame, first, 'same document keeps its admitted iframe');
    await frame.locator('#mode').filter({ hasText: 'Код 2FA' }).waitFor({ timeout: 5000 });
    await frame.locator('.match').first().waitFor({ timeout: 5000 });
    assert.equal(await site.locator('[name=otp]').inputValue(), '');
  } finally { await env.close(); }
});
