import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, chooser, closed } from './fixture.mjs';

async function replace(site, html) {
  await site.evaluate(markup => { document.body.innerHTML = markup; }, html);
}
async function refresh(popup) {
  await popup.locator('#refresh').click();
  await popup.locator('.match').first().waitFor();
}
const email = '<form><h1>Войти</h1><input type="email" name="loginfmt" placeholder="name.surname@example.test"><input hidden type="password"><input type="submit" value="Далее"></form>';

test('split sign-in shares a transient choice across popup, inline, SPA steps and navigation', { timeout: 60000 }, async () => {
  const env = await fixture({ allSuggestions: true, countReleases: true });
  const { site, popup, worker } = env;
  try {
    await replace(site, email);
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    assert.match(await popup.locator('#login-action').innerText(), /only the username/);
    const second = popup.locator('.match').nth(1);
    const chosen = await second.locator('.name').innerText();
    await second.click();
    await popup.locator('#notice').filter({ hasText: 'Username filled' }).waitFor();
    assert.equal(await site.locator('[type=email]').inputValue(), 'alice');
    assert.equal(await site.locator('[type=password]').inputValue(), '');
    assert.equal(await popup.evaluate(() => globalThis.releaseCount), 0);
    assert.equal(await popup.evaluate(async () => (await chrome.storage.local.get('autofillUsage')).autofillUsage), undefined);
    await popup.evaluate(async () => {
      const { syncSites, installInTab } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
      await installInTab(chrome, (await chrome.tabs.query({}))[0].id);
    });
    await site.bringToFront();
    await replace(site, '<form><input autocomplete="username"></form>');
    await site.locator('input').click();
    let picker = await chooser(site);
    assert.equal(await picker.locator('.match .name').first().innerText(), chosen);
    await picker.locator('.match').filter({ hasText: 'Second login' }).click();
    await closed(site);
    assert.equal(await site.locator('input').inputValue(), 'alice');
    assert.equal(await worker.evaluate(() => globalThis.releaseCount), 0);
    await replace(site, '<form><input type="password" autocomplete="current-password"></form>');
    await site.locator('input').click();
    picker = await chooser(site);
    assert.equal(await picker.locator('.match .name').first().innerText(), 'Second login');
    assert.equal(await site.locator('input').inputValue(), '');
    await picker.locator('.match').first().click();
    await closed(site);
    assert.equal(await site.locator('input').inputValue(), 'password-sentinel');
    assert.equal(await worker.evaluate(() => globalThis.releaseCount), 1);
    await site.goto('https://example.test/verification');
    await replace(site, '<form><input autocomplete="one-time-code"></form>');
    await popup.bringToFront(); await popup.reload();
    assert.equal(await popup.locator('.match .name').first().innerText(), 'Second login');
    assert.match(await popup.locator('#login-action').innerText(), /verification code/);
    await popup.locator('.match').first().click();
    await popup.locator('#notice').filter({ hasText: 'Verification code filled' }).waitFor();
    assert.match(await site.locator('input').inputValue(), /^\d{6}$/);
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});

test('unrelated forms only allow explicit username copy, stale steps stop before password release', { timeout: 60000 }, async () => {
  const env = await fixture({ countReleases: true });
  const { site, popup } = env;
  try {
    await replace(site, '<form><input type="email" autocomplete="email"><button>Subscribe</button></form>');
    await popup.locator('#pairing-code').fill(env.info.code); await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    await popup.evaluate(() => { navigator.clipboard.writeText = async text => { globalThis.copied = text; }; });
    assert.match(await popup.locator('#login-action').innerText(), /copy its username/);
    await popup.locator('.match').first().click();
    await popup.locator('#notice').filter({ hasText: 'Username copied' }).waitFor();
    assert.equal(await popup.evaluate(() => globalThis.copied), 'alice');
    assert.equal(await site.locator('input').inputValue(), '');
    assert.equal(await popup.evaluate(async () => (await chrome.storage.local.get('autofillUsage')).autofillUsage), undefined);
    for (const html of [
      '<input type="email">', '<input type="search" name="username">',
      '<form><input autocomplete="username"><input type="email"></form>',
      '<form><input disabled autocomplete="username"></form>',
      '<form><input type="email"><button>Рассылка</button></form>', '<main></main>'
    ]) {
      await replace(site, html); await refresh(popup);
      assert.match(await popup.locator('#login-action').innerText(), /copy its username/);
    }
    await replace(site, '<form><label>Email<input></label><button>Continue</button></form>');
    await refresh(popup);
    assert.match(await popup.locator('#login-action').innerText(), /only the username/);
    await site.locator('input').evaluate(field => { field.type = 'password'; });
    await popup.locator('.match').first().click();
    await popup.waitForFunction(() => !document.body.hasAttribute('aria-busy'));
    assert.match(await popup.locator('#page-message').textContent(), /Form changed/);
    assert.equal(await popup.locator('#page-message').isVisible(), true);
    assert.equal(await site.locator('input').inputValue(), '');
    assert.equal(await popup.evaluate(() => globalThis.releaseCount), 0);
    await replace(site, '<form><input autocomplete="username"><input type="password"></form>');
    await site.evaluate(() => {
      const [username, password] = document.querySelectorAll('input');
      username.addEventListener('input', () => { password.type = 'text'; }, { once: true });
    });
    await popup.locator('#retry-page').click();
    await popup.locator('.match').first().click();
    await popup.waitForFunction(() => !document.body.hasAttribute('aria-busy'));
    assert.match(await popup.locator('#page-message').textContent(), /Form changed/);
    assert.equal(await popup.locator('#page-message').isVisible(), true);
    assert.equal(await site.locator('input').last().inputValue(), '', 'a retyped destination receives no password');
    assert.equal(await popup.evaluate(async () => (await chrome.storage.local.get('autofillUsage')).autofillUsage), undefined);
    await replace(site, '<form><input type="password" autocomplete="new-password"><input type="password" autocomplete="new-password"></form>');
    await popup.locator('#retry-page').click();
    await popup.locator('.match').first().waitFor();
    assert.equal(await popup.locator('.match').first().isDisabled(), true);
    await popup.locator('#tab-generate').click(); await popup.locator('#generate-password').click();
    await popup.locator('#use-generated').click();
    await popup.locator('#notice').filter({ hasText: 'Password filled' }).waitFor();
    assert.ok(await site.evaluate(() => {
      const [a,b] = document.querySelectorAll('input');
      return a.value.length > 0 && a.value === b.value;
    }));
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});

test('the first click opens suggestions and fills on request while the document is still loading', { timeout: 60000 }, async () => {
  const env = await fixture({ allSuggestions: true });
  const { site, popup } = env;
  // Hold the parser after a usable field. A document_idle listener misses
  // this click, and a deferred executeScript cannot finish until release.
  const parser = Promise.withResolvers();
  try {
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    await popup.evaluate(async () => {
      const { syncSites } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
    });
    await site.route('https://example.test/slow-sign-in', route => route.fulfill({
      contentType: 'text/html',
      body: '<!doctype html><form><input type="email" autocomplete="username" style="height:32px"><button>Next</button></form><script src="/blocked.js"></script>'
    }));
    await site.route('https://example.test/blocked.js', async route => {
      await parser.promise;
      await route.fulfill({ contentType: 'text/javascript', body: 'void 0;' });
    });
    await site.bringToFront();
    await site.goto('https://example.test/slow-sign-in', { waitUntil: 'commit' });
    const field = site.locator('input');
    await field.click();
    const frame = await chooser(site);
    const account = frame.locator('.match').first();
    await account.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await site.evaluate(() => document.readyState), 'loading');
    assert.equal(await field.inputValue(), '', 'opening does not fill');
    await account.click();
    await closed(site);
    assert.equal(await field.inputValue(), 'alice');
    parser.resolve();
    await site.waitForLoadState('load');
    await site.route('https://example.test/autofocus', route => route.fulfill({
      contentType: 'text/html',
      body: '<!doctype html><form><input autofocus autocomplete="username" style="height:32px"><button>Next</button></form>'
    }));
    await site.goto('https://example.test/autofocus');
    await site.waitForFunction(() => document.activeElement === document.querySelector('input'));
    assert.equal(await site.locator('[id^="zann-inline-"]').count(), 0, 'autofocus alone does not open the chooser');
    await field.click();
    await (await chooser(site)).locator('.match').first().waitFor();
    await field.press('Escape');
    await closed(site);
    await field.press('Tab');
    await site.keyboard.press('Shift+Tab');
    await (await chooser(site)).locator('.match').first().waitFor();
    assert.equal(await field.inputValue(), '');
    assert.deepEqual(env.errors, []);
  } finally { parser.resolve(); await env.close(); }
});
