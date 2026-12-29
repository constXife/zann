import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';

test('toolbar links password and form-free SSO websites without capture or automatic fill', { timeout: 90000 }, async () => {
  const env = await fixture();
  const { site, popup } = env;
  try {
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    async function review(name, mode) {
      await popup.locator('#tab-link').click();
      await popup.locator('#link-name').fill(name);
      await popup.locator('#link-search button').click();
      await popup.locator('#link-review').waitFor();
      assert.equal(await popup.locator('#link-origin').textContent(), 'https://example.test/');
      assert.equal(await popup.locator('#confirm-link').isDisabled(), true);
      await popup.locator('#link-account').selectOption({ label: name });
      assert.equal(await popup.locator('#confirm-link').isDisabled(), true);
      await popup.locator('#link-method input[value=' + mode + ']').check();
      await popup.locator('#confirm-link').click();
    }
    await review('Corporate login', 'password');
    await popup.locator('.match').filter({ hasText: 'Corporate login' }).waitFor();
    assert.equal(await site.locator('[name=password]').inputValue(), '');
    await site.evaluate(() => document.querySelector('form').remove());
    await popup.locator('#refresh').click();
    await popup.locator('#no-form').waitFor();
    await review('Sibling 32', 'sso');
    await popup.locator('#notice').filter({ hasText: 'Linked via SSO' }).waitFor();
    await site.reload();
    await popup.locator('#retry-page').click();
    await popup.waitForFunction(() => document.querySelectorAll('.match').length === 3);
    assert.equal(await popup.locator('.match').filter({ hasText: 'Sibling 32' }).count(), 0);
    await review('Sibling 32', 'password');
    await popup.locator('#notice').filter({ hasText: 'already listed' }).waitFor();
    assert.deepEqual(Object.keys(await popup.evaluate(() => chrome.storage.local.get(null))), ['identity']);
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
