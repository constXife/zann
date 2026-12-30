import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, stat } from 'node:fs/promises';
import { setTimeout as wait } from 'node:timers/promises';
import { fixture } from './fixture.mjs';

test('a changed directory invalidates a username step without a password request', { timeout: 30000 }, async () => {
  const env = await fixture({ countReleases: true });
  const { site, popup } = env;
  try {
    await site.evaluate(() => { document.body.innerHTML = '<form><input autocomplete="username"></form>'; });
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    const command = env.ready.replace(/\.json$/, '.add-login');
    await writeFile(command, '', { flag: 'wx', mode: 0o600 });
    for (let i = 0; i < 100; i++) {
      try { await stat(command); }
      catch (cause) { if (cause.code === 'ENOENT') break; throw cause; }
      await wait(20);
    }
    await popup.locator('.match').first().click();
    await popup.locator('#page-message').filter({ hasText: 'Login changed' }).waitFor({ timeout: 5000 });
    assert.equal(await site.locator('input').inputValue(), '');
    assert.equal(await popup.evaluate(() => globalThis.releaseCount), 0);
    assert.equal(await popup.evaluate(async () => (await chrome.storage.local.get('autofillUsage')).autofillUsage), undefined);
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
