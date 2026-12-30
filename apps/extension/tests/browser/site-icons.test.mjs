import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, chooser, closed } from './fixture.mjs';

// Delay only Chrome's local favicon service in the disposable test profile.
function holdIcons() {
  const gate = Promise.withResolvers();
  const fetchResource = globalThis.fetch;
  globalThis.releaseIcons = () => { globalThis.fetch = fetchResource; gate.resolve(); };
  globalThis.iconStarted = false;
  globalThis.fetch = async (...args) => {
    if (new URL(args[0], location.href).pathname === '/_favicon/') {
      globalThis.iconStarted = true;
      await gate.promise;
    }
    return fetchResource(...args);
  };
}

test('held favicon requests neither block accounts nor replace buttons or delay filling', { timeout: 60000 }, async () => {
  const env = await fixture({ allSuggestions: true });
  const { site, popup, worker } = env;
  try {
    await popup.evaluate(holdIcons);
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.waitForFunction(() => globalThis.iconStarted);
    const row = popup.locator('.match').first();
    await row.waitFor({ timeout: 5000 });
    assert.equal(await popup.locator('.match').count(), 2);
    assert.equal(await row.locator('canvas').count(), 0);
    await row.evaluate(button => { globalThis.initialButton = button; button.focus(); });
    await popup.evaluate(() => globalThis.releaseIcons());
    await row.locator('canvas.site-icon').waitFor({ timeout: 5000 });
    assert.ok(await row.evaluate(button => button === globalThis.initialButton && button === document.activeElement));

    await popup.evaluate(holdIcons);
    await popup.locator('#refresh').click();
    await popup.waitForFunction(() => globalThis.iconStarted);
    await row.click({ timeout: 5000 });
    await popup.locator('#notice').filter({ hasText: 'Login filled' }).waitFor({ timeout: 5000 });
    await popup.evaluate(() => globalThis.releaseIcons());
    await popup.evaluate(async () => {
      const { syncSites } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
    });
    await site.bringToFront();

    for (const fill of [false, true]) {
      await worker.evaluate(holdIcons);
      // Each document preloads independently, before the first focus.
      await site.reload();
      const field = site.locator('[name=username]');
      await field.click();
      const frame = await chooser(site);
      const account = frame.locator('.match').first();
      await account.waitFor({ timeout: 5000 });
      assert.equal(await worker.evaluate(() => globalThis.iconStarted), true);
      assert.equal(await frame.locator('canvas.site-icon').count(), 0);
      assert.equal(await field.inputValue(), '');
      if (fill) {
        await field.press('Enter'); await closed(site);
        assert.equal(await field.inputValue(), 'alice');
        await worker.evaluate(() => globalThis.releaseIcons());
      } else {
        await field.press('ArrowDown');
        const selected = frame.locator('.match[aria-selected=true]');
        await frame.locator('.match[aria-posinset="2"][aria-selected=true]').waitFor();
        await selected.evaluate(button => { globalThis.initialButton = button; });
        await worker.evaluate(() => globalThis.releaseIcons());
        await selected.locator('canvas.site-icon').waitFor({ timeout: 5000 });
        assert.ok(await selected.evaluate(button => button === globalThis.initialButton));
        await field.press('Escape'); await closed(site);
      }
    }
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
