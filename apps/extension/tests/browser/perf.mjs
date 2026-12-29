// Manual end-to-end benchmark. All timestamps come from Chromium, including
// the trusted click and the first rendered login. Playwright waits are outside
// the measured spans. Values from separate contexts use a shared time origin.
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { fixture, chooser, closed, routeLogin } from './fixture.mjs';
import { instrument, installFormTimers, displayInfo, frameInterval } from './perf-probes.mjs';

import { traceRender, frameBudget, withinFrame } from './render-trace.mjs';
import { measureReveal, compareVisibility } from './reveal.mjs';

const compareDisplay = process.argv.includes('--compare-display');
const tracing = process.argv.includes('--trace-render');
const headed = process.argv.includes('--headed');
const early = process.argv.includes('--early-focus');
const rounds = 15;
const warmups = 2;
const idleControls = 5;
const idleDelay = 5500;
const duration = span => span.end - span.start;
const all = (spans, key) => spans.filter(span => span.key === key);
const sum = (spans, key) => all(spans, key).reduce((ms, span) => ms + duration(span), 0);
const first = (spans, key) => spans.find(span => span.key === key);

function report(name, rows) {
  const timings = {};
  for (const key of Object.keys(rows[0])) {
    const values = rows.map(row => row[key]).sort((a, b) => a - b);
    assert(values.every(Number.isFinite), 'missing measurement: ' + key);
    const at = p => +values[Math.ceil(values.length * p) - 1].toFixed(2);
    timings[key] = [at(.5), at(.9)];
  }
  console.log(name, JSON.stringify(timings));
}

function lookup(view, spans, matches, render = 1, expiredPreload = false) {
  const pages = all(spans, 'login_page');
  const queries = [...all(spans, 'query'), ...pages];
  const connections = all(spans, 'connect').length;
  assert.equal(connections, expiredPreload ? 2 : render === 2 ? 0 : 1);
  assert.equal(all(spans, 'pair_status').length, connections);
  if (render > 1) {
    for (const key of ['query', 'login_page', 'site_icons', 'icons', 'search', 'observer_connect']) {
      assert.equal(all(spans, key).length, 0, 'unexpected work on cache hit: ' + key);
    }
    return { connections, connect: sum(spans, 'connect'), frameChecks: sum(spans, 'frames'),
      domToPaint: view.paint - view.dom };
  }
  assert.equal(all(spans, 'query').length, 1);
  assert.equal(pages.length, matches > 32 ? Math.ceil(matches / 32) : 0);
  assert.equal(view.initial, Math.min(matches, 32));
  assert.equal(all(spans, 'site_icons').length, 1);
  const receive = all(spans, 'receive');
  assert(view.paint >= view.dom, 'first row must render after insertion');
  return {
    ...(render === 1 && { responseEnd: view.responseEnd, interactive: view.interactive, beforeWasm: view.init, wasm: view.wasm }),
    connections, connect: sum(spans, 'connect'),
    ...(connections && { hello: duration(receive[0]) }), pairStatus: sum(spans, 'pair_status'),
    pages: pages.length || 1, query: sum(spans, 'query'), pageRPCs: sum(spans, 'login_page'),
    queryWait: queries.reduce((total, q) => total + duration(receive.find(r => r.start >= q.start && r.end <= q.end)), 0),
    icons: sum(spans, 'icons'), iconRPC: sum(spans, 'site_icons'),
    frameChecks: sum(spans, 'frames'), listDOM: view.dom - view.start,
    domToPaint: view.paint - view.dom
  };
}

async function rendered(page, matches, render = 1) {
  // Element Timing reports the first visible login text, even when a loading
  // message or an earlier extension frame has already been rendered.
  await page.waitForFunction(n => globalThis.__view?.render === n && globalThis.__view.paint && globalThis.__view.complete && globalThis.__view.icons, render, { timeout: 5000, polling: 50 });
  const view = await page.evaluate(() => globalThis.__view);
  assert.equal(await page.locator('.match').first().getAttribute('aria-setsize'), String(matches));
  return view;
}

function resetForm() {
  document.activeElement?.blur();
  document.querySelector('form').reset();
  for (const key in globalThis.__form) delete globalThis.__form[key];
}
function filledForm() {
  if (!document.querySelector('[name=password]').value || !document.querySelector('[name=username]').value) {
    throw new Error('Fill failed');
  }
  return globalThis.__form;
}

async function measurePopup({ site, popup }, matches, clickTime) {
  const rows = [];
  for (let i = -warmups; i < rounds; i++) {
    await site.evaluate(resetForm);
    await popup.reload();
    const view = await rendered(popup, matches);
    const spans = await popup.evaluate(() => globalThis.__times.splice(0));
    await popup.locator('.match').first().click();
    await popup.waitForFunction(() => !document.body.hasAttribute('aria-busy'));
    const form = await site.evaluate(filledForm);
    const fill = await popup.evaluate(() => globalThis.__times.splice(0));
    assert.equal(all(fill, 'fill').length, 1);
    assert.equal(all(fill, 'connect').length, 0, 'warm fill must reuse the search connection');
    if (i >= 0) rows.push({
      paint: view.paint - view.origin, dom: view.dom - view.origin,
      complete: view.complete - view.origin, iconDelivery: view.icons - view.origin, ...lookup(view, spans, matches),
      clickToInput: form.input - clickTime(), fillRPC: sum(fill, 'fill')
    });
  }
  report('popup', rows);
}

async function measureInline({ site, worker }, matches, clickTime, checkExpiry) {
  await site.bringToFront();
  await site.addInitScript(installFormTimers);
  const traces = { first: [], repeat: [] }, initial = [], repeat = [], firstFill = [], repeatFill = [], expired = [], expiredPreloads = [];
  for (let i = -warmups; i < rounds + (checkExpiry ? idleControls : 0); i++) {
    // Each pair starts with a fresh top document, a warm worker and a warm vault.
    await routeLogin(site.context());
    await worker.evaluate(() => { globalThis.__times.length = 0; });
    await site.goto('https://example.test/login', { waitUntil: 'networkidle' });
    await site.context().unrouteAll({ behavior: 'wait' });
    if (i >= rounds) {
      await sleep(idleDelay);
      expiredPreloads.push((await openAndFill(null, false, true)).lookup);
      continue;
    }
    const firstOpen = await openAndFill(null, tracing && i >= 0);
    const secondOpen = await openAndFill(firstOpen, tracing && i >= 0);
    if (i < 0) continue;
    initial.push(firstOpen.lookup); repeat.push(secondOpen.lookup);
    firstFill.push(firstOpen.fill); repeatFill.push(secondOpen.fill);
    if (checkExpiry && i < idleControls) {
      await sleep(idleDelay);
      expired.push((await openAndFill(secondOpen)).lookup);
    }
  }
  if (tracing) for (const [name, rows] of Object.entries(traces)) {
    report(name + 'Trace', rows);
    console.log(name + 'Within120Hz', JSON.stringify(withinFrame(rows)));
  }
  report('first', initial); report('repeat', repeat);
  if (expired.length) report('afterIdle', expired);
  if (expiredPreloads.length) report('firstAfterIdle', expiredPreloads);
  report('firstFill', firstFill); report('repeatFill', repeatFill);

  async function openAndFill(previous, profile, expiredPreload = false) {
    const finishTrace = profile && await traceRender(site);
    if (previous || !early) {
      await site.evaluate(resetForm);
      await site.locator('[name=username]').click();
    }
    // Let the picker paint without a Playwright loop in its renderer.
    await sleep(200);
    const frame = await chooser(site);
    const render = previous ? previous.render + 1 : 1;
    const view = await rendered(frame, matches, render).catch(async error => {
      console.error(await frame.evaluate(() => globalThis.__view), await worker.evaluate(() => globalThis.__times.map(t => t.key)));
      throw error;
    });
    const trace = finishTrace && await finishTrace(view);
    const cadence = compareDisplay ? { frameInterval: await site.evaluate(frameInterval) } : {};
    if (previous) {
      assert(previous.frame === frame, 'expected the same iframe');
      assert.equal(view.origin, previous.origin, 'iframe document reloaded');
    }
    const { spans, sent } = await worker.evaluate(() => ({ spans: globalThis.__times.splice(0), sent: globalThis.__sent }));
    await frame.locator('.match').first().click();
    await sleep(100);
    await closed(site);
    await site.waitForFunction(() => globalThis.__form.frame, null, { timeout: 5000 });
    const form = await site.evaluate(filledForm);
    if (trace) traces[previous ? 'repeat' : 'first'].push(frameBudget(view, form, trace));
    const fill = await worker.evaluate(() => globalThis.__times.splice(0));
    const click = clickTime();
    const rpc = first(fill, 'fill');
    assert.equal(all(fill, 'fill').length, 1);
    assert.equal(all(fill, 'connect').length, 0, 'warm fill must reuse the search connection');
    const search = first(spans, 'search');
    const attach = first(spans, 'attach');
    assert.equal(all(spans, 'bind').length, previous ? 0 : 1);
    const bind = first(spans, 'bind');
    const status = first(spans, 'pair_status');
    if (!previous) {
      assert.equal(bind.start > form.focus, early, 'unexpected preload timing');
      assert(first(spans, 'connect').start <= form.focus, 'connect during preload');
      if (!early) assert(status.end <= form.focus, 'preload should have completed');
      if (expiredPreload) assert(all(spans, 'connect')[1]?.start >= form.focus, 'no idle reconnect');
    }
    const staged = !previous && !early;
    if (staged) {
      assert(view.dom < form.focus && view.icons < form.focus, 'first page and icons prepared before focus');
      assert.equal(all(spans, 'observer_login_revision').length, 1);
      assert.equal(all(spans, 'login_page').filter(r => r.start < form.focus).length, matches > 32 ? 1 : 0);
    } else if (!previous) {
      assert(first(spans, 'query').start >= form.focus);
      assert.equal(all(spans, 'observer_login_revision').length, 1);
    }
    if (previous || staged) {
      const [ancestry] = all(spans, 'identify').filter(span => span.start >= form.pointer);
      assert.equal(all(spans, 'checkPairing').length, 1, 'one pairing check per press');
      assert(ancestry && ancestry.start <= first(spans, 'open').start, 'start admission before open');
      const pairing = first(spans, 'checkPairing');
      assert(ancestry && pairing && pairing.start <= ancestry.end && ancestry.start <= pairing.end,
        'pairing and iframe challenge must overlap');
      assert.equal(all(spans, 'login_revision').length, 1);
      const check = first(spans, 'login_revision');
      const field = first(spans, 'checkField');
      assert(check.start >= Math.max(form.focus, ancestry.end, pairing.end) && check.end <= sent);
      assert(field.start >= Math.max(form.focus, ancestry.end, pairing.end) && field.end <= sent);
    }
    if (!previous) assert(search.start <= attach.start, 'lookup precedes admission');
    assert.equal(all(spans, 'attach').length, 1);
    assert(sent >= attach.start && (previous || sent >= search.end), 'results require both lookup and picker');
    assert(view.paint >= form.focus && (!previous || view.start >= form.focus));
    const timings = {
      ...(!previous && { complete: view.complete - form.focus, iconDelivery: view.icons - form.focus }),
      ...((previous || staged) && { pointerToFocus: form.focus - form.pointer,
        admissionLead: first(spans, 'open').start - first(spans, 'checkPairing').start }),
      paint: view.paint - form.focus, dom: view.dom - form.focus, ...cadence,
      ...(!previous && { navigationToBind: bind.start - view.origin, bindToFocus: form.focus - bind.start }),
      ...(!previous && { focusToSearch: search.start - form.focus, pairedBeforeFocus: form.focus - status.end,
        focusToQuery: first(spans, 'query').start - form.focus, searchDuration: duration(search) }),
      validate: sum(spans, 'login_revision'),
      admission: sent - first(spans, 'open').start, focusToPublish: sent - form.focus, ...lookup(view, spans, matches, render, expiredPreload)
    };
    const fillTimes = {
      clickToInput: form.input - click, clickToFrameTask: form.frame - click,
      clickToRequest: rpc.start - click, connections: all(fill, 'connect').length,
      fillRPC: duration(rpc),
      replyToInput: form.input - rpc.end, clickToComplete: first(fill, 'action').end - click
    };
    return { frame, render, origin: view.origin, lookup: timings, fill: fillTimes };
  }
}

async function run(total, matches, variant, display) {
  const env = await fixture({ matches, allSuggestions: true, benchmark: { total, display, instrument: async directory => {
    if (variant === 'visibility') await compareVisibility(directory);
    await instrument(directory, !variant || variant === 'tagged');
  } } });
  const { site, popup } = env;
  try {
    console.log({ total, matches, rounds, warmups, chromium: site.context().browser().version() });
    if (display) console.log(display, JSON.stringify(await displayInfo(site)));
    await popup.locator('#pairing-code').fill(env.info.code);
    await popup.locator('#pair').click();
    await popup.locator('.match').first().waitFor({ timeout: 10000 });
    await popup.evaluate(async () => {
      const { syncSites, installInTab } = await import('./sites.js');
      await syncSites(chrome, navigator.locks);
      await installInTab(chrome, (await chrome.tabs.query({}))[0].id);
    });
    // Release Playwright interception and its cache override before timing.
    await site.context().unrouteAll({ behavior: 'wait' });
    await site.evaluate(installFormTimers);
    let click;
    for (const page of [site, popup]) page.on('console', message => {
      const match = /^zann-bench-click (\d+(?:\.\d+)?)$/.exec(message.text());
      if (match) click = Number(match[1]);
    });
    const clickTime = () => {
      const time = click;
      click = undefined;
      assert(Number.isFinite(time), 'missing trusted click');
      return time;
    };
    if (variant) {
      await site.goto('about:blank');
      await popup.close();
      report(variant, await measureReveal(site, variant, rounds, warmups));
      return;
    }
    if (!tracing && !early && !display) await measurePopup(env, matches, clickTime);
    // Do not activate the setup document and start a speculative handshake
    // that crosses the measurement boundary of the first navigation.
    await site.goto('about:blank');
    await popup.close();
    await measureInline(env, matches, clickTime, !display && !early && total === 4096 && matches === 2);
    assert.equal(env.errors.length, 0);
  } finally { await env.close(); }
}

console.log('Milliseconds [median, p90]. Nested spans overlap.', { idleControls, idleDelay });
// Six matches fill the same virtual window as 1024 without any subsequent pages.
const scenarios = early ? [[4096, 2]] : tracing ? [[4096, 2], [4096, 6], [4096, 1024]] : [[512, 2], [4096, 2], [4096, 1024]];
if (tracing) assert(!early, 'render tracing requires a preloaded iframe');
if (headed) assert(tracing && !compareDisplay && !process.argv.includes('--trace-pixels'), 'use --headed with --trace-render');
if (compareDisplay) {
  assert(!early && !tracing && !process.argv.includes('--trace-pixels'), 'run each diagnostic separately');
  for (const [i, [total, matches]] of scenarios.entries()) {
    // Alternate which mode goes first. Only one browser runs at a time.
    for (const mode of i % 2 ? ['headless', 'headed'] : ['headed', 'headless']) {
      await run(total, matches, undefined, mode);
    }
  }
} else if (process.argv.includes('--trace-pixels')) {
  assert(!early && !tracing, 'run each diagnostic separately');
  for (const variant of ['retained', 'tagged', 'visibility']) await run(512, 2, variant);
} else {
  for (const [total, matches] of scenarios) await run(total, matches, undefined, headed ? 'headed' : undefined);
}
