import test from 'node:test';
import { appendFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { fixture, chooser, closed } from './fixture.mjs';

const titles = () => [...document.querySelectorAll('.match .name')].map(node => node.textContent);
test('1024 native matches use bounded DOM windows, local filtering and correct deep keyboard selection in both surfaces', { timeout: 90000 }, async () => {
  const env = await fixture({ matches: 1024, instrument: directory =>
    appendFile(directory + '/native.js', `
      globalThis.lookups = 0;
      const request = NativeConnection.prototype.request;
      NativeConnection.prototype.request = function (body) {
        if (['query', 'login_page', 'site_icons'].includes(body.method)) globalThis.lookups++;
        return request.call(this, body);
      };
    `) });
  const { site, popup } = env;
  try {
    await popup.locator('#pairing-code').fill(env.info.code); await popup.locator('#pair').click();
    await popup.locator('#login-filter').waitFor();
    await popup.locator('#login-count').filter({ hasText: '1024 logins' }).waitFor();
    assert.ok(await popup.locator('.match').count() <= 9, 'full result is not rendered into DOM');
    assert.equal(await popup.locator('.match').first().getAttribute('aria-setsize'), '1024');
    await popup.locator('#matches').evaluate(node => { node.scrollTop = node.scrollHeight; });
    await popup.waitForFunction(() => Number(document.querySelector('.match')?.getAttribute('aria-posinset')) > 1000);
    assert.ok(await popup.locator('.match').count() <= 9);
    await popup.locator('#login-filter').fill('  PERSON-0999@EXAMPLE.TEST  ');
    await popup.locator('#login-count').filter({ hasText: '1 of 1024' }).waitFor();
    assert.deepEqual(await popup.evaluate(titles), ['Account 0999']);
    assert.equal(await popup.locator('#matches').evaluate(node => node.scrollTop), 0);
    await popup.locator('#login-filter').fill('not-a-login');
    await popup.locator('#login-empty').waitFor();
    await popup.locator('#login-filter').press('Enter');
    assert.equal(await popup.locator('.match').count(), 0);
    assert.equal(await site.locator('[name=password]').inputValue(), '', 'empty filtered selection cannot fill');
    assert.equal((await popup.evaluate(() => chrome.storage.local.get('autofillUsage'))).autofillUsage, undefined, 'filter/scroll never record use');
    await popup.locator('#login-filter').fill('');
    await popup.locator('#login-count').filter({ hasText: '1024 logins' }).waitFor();
    await popup.locator('#login-filter').press('End');
    const selected = popup.locator('.match[aria-selected=true]');
    assert.equal(await selected.getAttribute('aria-posinset'), '1024');
    await popup.locator('#login-filter').press('PageUp');
    assert.equal(await popup.locator('.match[aria-selected=true]').getAttribute('aria-posinset'), '1019');
    await popup.locator('#login-filter').press('PageDown');
    assert.equal(await selected.getAttribute('aria-posinset'), '1024');
    const lastUsername = await selected.locator('.user').textContent();
    assert.ok(await popup.locator('.match').count() <= 9);
    await popup.locator('#login-filter').press('Enter');
    await popup.locator('#notice').filter({ hasText: 'Login filled' }).waitFor();
    assert.equal(await site.locator('[name=username]').inputValue(), lastUsername, 'deep filtered index maps to the selected native item');
    await popup.evaluate(async () => {
      const { syncSites, installInTab } = await import('./sites.js');
      await syncSites(chrome, navigator.locks); await installInTab(chrome, (await chrome.tabs.query({}))[0].id);
    });
    // Deliberately stall the first favicon fetch. This leaves all later
    // pages pending and exercises a real fill on the very first ranked page.
    await env.worker.evaluate(() => {
      const fetch = globalThis.fetch;
      globalThis.fetch = async (...args) => {
        globalThis.fetch = fetch;
        await new Promise(resolve => { globalThis.releaseIcon = resolve; });
        return fetch(...args);
      };
    });
    await site.bringToFront();
    await site.evaluate(() => document.querySelector('form').reset());
    await site.locator('[name=username]').click();
    const early = await chooser(site);
    const top = early.locator('.match').first();
    await top.waitFor();
    assert.equal(await top.getAttribute('aria-setsize'), '32');
    assert.equal(await top.locator('.user').textContent(), lastUsername, 'last row promoted before any subsequent page');
    await top.click();
    await closed(site);
    assert.equal(await site.locator('[name=username]').inputValue(), lastUsername);
    await env.worker.evaluate(() => globalThis.releaseIcon());
    await site.evaluate(() => document.activeElement.blur());
    await site.locator('[name=username]').click();
    const picker = await chooser(site); await picker.locator('#login-filter').waitFor();
    await picker.locator('#login-count').filter({ hasText: '1024' }).waitFor();
    assert.ok(await picker.locator('.match').count() <= 8);
    const lookups = await env.worker.evaluate(() => globalThis.lookups);
    assert.ok(lookups > 0);
    await picker.locator('#login-filter').fill('account 0999');
    await picker.locator('#login-count').filter({ hasText: '1 из 1024' }).waitFor();
    assert.deepEqual(await picker.evaluate(titles), ['Account 0999']);
    await picker.locator('#login-filter').press('Enter');
    await closed(site);
    assert.equal(await site.locator('[name=username]').inputValue(), 'person-0999@example.test', 'filtered inline selection maps to the actual native item');
    const origin = await picker.evaluate(() => performance.timeOrigin);
    assert.equal(await picker.evaluate(() => {
      const input = document.querySelector('#login-filter');
      return document.body.inert && !!document.querySelector('.match:disabled') && !document.querySelector('.match:enabled') &&
        !input.value && input.disabled && !document.querySelector('#status').textContent;
    }), true, 'hidden chooser keeps disabled rows and clears its filter and status');
    await site.evaluate(() => {
      const search = document.createElement('input');
      search.type = 'search'; document.body.prepend(search);
    });
    await site.locator('input[type=search]').click();
    assert.equal(await picker.evaluate(() => document.body.inert), true);
    await site.locator('[name=password]').click();
    const reopened = await chooser(site);
    assert.ok(reopened === picker, 'same iframe element');
    assert.equal(await reopened.evaluate(() => performance.timeOrigin), origin, 'same loaded document');
    await reopened.locator('#login-count').filter({ hasText: '1024' }).waitFor();
    assert.equal(await reopened.locator('#login-filter').inputValue(), '');
    assert.equal(await reopened.locator('.match .name').first().textContent(), 'Account 0999', 'promote deep result after fill');
    assert.equal(await reopened.locator('.match[aria-selected=true]').getAttribute('aria-posinset'), '1');
    assert.equal(await reopened.locator('#items').evaluate(element => element.scrollTop), 0);
    await reopened.locator('#login-filter').press('End');
    await reopened.locator('#login-filter').press('Escape');
    await closed(site);
    await site.locator('[name=otp]').click();
    await picker.locator('#mode').waitFor({ state: 'visible' });
    await picker.locator('.match').first().waitFor();
    assert.equal(await picker.locator('#items').evaluate(element => element.scrollTop), 0);
    assert.equal(await picker.locator('.match[aria-selected=true]').getAttribute('aria-posinset'), '1');
    assert.equal(await env.worker.evaluate(() => globalThis.lookups), lookups, 'no new directory, label or icon RPCs after deep fill and Escape');
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
