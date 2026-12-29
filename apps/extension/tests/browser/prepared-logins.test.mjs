import assert from 'node:assert/strict';
import test from 'node:test';
import { appendFile, writeFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { fixture, preloaded, chooser, closed } from './fixture.mjs';

function recordAdmission(directory) {
  return appendFile(directory + '/inline-session.js', `
    import { NativeConnection } from './native.js';
    const events = globalThis.admissions = [];
    for (const name of ['prepare', 'abandon', 'claim']) {
      const original = PreparedLogins.prototype[name];
      PreparedLogins.prototype[name] = function (...args) {
        events.push(name);
        return original.apply(this, args);
      };
    }
    const send = NativeConnection.prototype.request;
    NativeConnection.prototype.request = function (...args) {
      events.push('rpc');
      return send.apply(this, args);
    };
  `);
}

async function checkPointerAdmission({ site, worker }, frame) {
  await worker.evaluate(() => { globalThis.admissions.length = 0; });
  const login = site.locator('[name=username]');
  await login.evaluate(field => {
    field.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, isPrimary: true, button: 0 }));
    field.addEventListener('pointerdown', event => event.preventDefault(), { once: true });
  });
  await login.click();
  const events = () => worker.evaluate(() => globalThis.admissions);
  const end = Date.now() + 2500;
  while (!(await events()).includes('abandon') && Date.now() < end) await sleep(20);
  assert.deepEqual(await events(), ['prepare', 'abandon'], 'only the trusted press ran checks, no native request');
  assert.equal(await frame.evaluate(() => document.body.inert && !document.querySelector('.match:enabled')), true);
  assert.equal(await login.evaluate(field => field.matches(':focus')), false);
  await site.keyboard.press('Tab');
  await (await chooser(site)).locator('.match').first().waitFor();
  assert.deepEqual(await events(), ['prepare', 'abandon', 'claim', 'prepare', 'rpc'], 'Tab requires fresh admission');
  await site.keyboard.press('Escape');
  await closed(site);
  await site.evaluate(() => document.activeElement.blur());
  await worker.evaluate(() => { globalThis.admissions.length = 0; });
  // The page redirects focus in the same task, before the expiry timer.
  await login.evaluate(field => field.addEventListener('pointerdown', event => {
    event.preventDefault();
    document.querySelector('[name=password]').focus();
  }, { once: true }));
  await login.click();
  await (await chooser(site)).locator('.match').first().waitFor();
  assert.deepEqual((await events()).filter(name => name !== 'abandon'),
    ['prepare', 'claim', 'prepare', 'rpc'], 'a different input must obtain its own challenge');
  await site.keyboard.press('Escape');
  await closed(site);
  await site.evaluate(() => document.activeElement.blur());
  await worker.evaluate(() => { globalThis.admissions.length = 0; });
  await login.click();
  await (await chooser(site)).locator('.match').first().waitFor();
  assert.deepEqual(await events(), ['prepare', 'claim', 'rpc'], 'focus joins the press before checking the vault');
}

test('hidden first page survives idle expiry, clears on edits and lock, and never releases a secret', { timeout: 45000 }, async () => {
  const env = await fixture({ allSuggestions: true, instrument: recordAdmission });
  const { site, popup } = env;
  try {
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor();
    await popup.evaluate(async () => (await import('./sites.js')).syncSites(chrome, navigator.locks));
    await site.bringToFront();
    async function prepare(count) {
      await site.reload({ waitUntil: 'networkidle' });
      const frame = await preloaded(site);
      await frame.waitForFunction(n => document.body.inert &&
        document.querySelectorAll('.match:disabled').length === n &&
        document.querySelectorAll('canvas.site-icon').length === n, count, { timeout: 5000, polling: 50 });
      assert.deepEqual(await frame.evaluate(() => [
        getComputedStyle(document.body).visibility, getComputedStyle(document.body).willChange
      ]), ['hidden', 'auto']);
      const owner = await frame.frameElement();
      assert.deepEqual(await owner.evaluate(node => [node.inert, getComputedStyle(node).visibility]), [true, 'hidden']);
      await owner.dispose();
      assert.equal(await site.locator('[name=password]').inputValue(), '');
      return frame;
    }
    async function invalidate(frame, action) {
      await writeFile(env.ready.replace(/\.json$/, '.' + action), '', { flag: 'wx', mode: 0o600 });
      // An invisible iframe can stop receiving animation frames.
      await frame.waitForFunction(() => document.body.hidden && !document.querySelector('.match, canvas'), null, { timeout: 4000, polling: 50 });
      assert.equal(await frame.evaluate(() => getComputedStyle(document.body).willChange), 'auto');
    }
    const first = await prepare(2);
    const sample = first.locator('.match').first();
    await sample.evaluate(row => { row.dataset.cacheProbe = 'retained'; });
    await checkPointerAdmission(env, first);
    await site.keyboard.press('Escape');
    await closed(site);
    assert.equal(await sample.getAttribute('data-cache-probe'), 'retained');
    assert.deepEqual(await first.evaluate(() => {
      const body = getComputedStyle(document.body);
      return [document.body.inert, body.opacity, body.willChange,
        getComputedStyle(document.querySelector('.login-window')).willChange];
    }), [true, '0', 'opacity', 'transform']);
    await sleep(5500);
    assert.equal(await first.locator('.match').count(), 2);
    await invalidate(first, 'add-login');
    await site.evaluate(() => document.activeElement?.blur());
    await site.locator('[name=username]').click();
    const updated = await chooser(site);
    await updated.locator('.match').filter({ hasText: 'Changed login' }).waitFor({ timeout: 4000 });
    await site.keyboard.press('Escape');
    await closed(site);
    const next = await prepare(3);
    await site.locator('[name=username]').click();
    const opened = await chooser(site);
    await opened.locator('.match').first().waitFor();
    await site.keyboard.press('Escape');
    await closed(site);
    await invalidate(next, 'lock');
    await site.evaluate(() => document.activeElement?.blur());
    await site.locator('[name=username]').click();
    const locked = await chooser(site);
    await locked.locator('#retry').waitFor({ timeout: 4000 });
    assert.equal(await locked.locator('.match').count(), 0);
    assert.equal(await site.locator('[name=password]').inputValue(), '');
    assert.deepEqual(env.errors, []);
  } finally { await env.close(); }
});
