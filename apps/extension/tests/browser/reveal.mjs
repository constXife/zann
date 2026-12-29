// Diagnostic only. Capture only the routed, synthetic login page, before
// any fill. Never store images or send them to site or extension scripts.
import assert from 'node:assert/strict';
import { appendFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { chooser, preloaded, closed, routeLogin } from './fixture.mjs';
import { installFormTimers } from './perf-probes.mjs';

// Compare with the previous inner visibility gate in a disposable copy.
export async function compareVisibility(directory) {
  await appendFile(directory + '/inline.css', `
    body.retain-list, body.retain-list .login-window { will-change: auto; }
    body.retain-list[inert] { visibility: hidden; opacity: 1; }
  `);
}

// Decode in a separate empty document after each measurement. The fixture
// uses a white background and high-contrast text. Check the same rectangle
// with the chooser hidden and visible to reject unrelated image changes.
async function firstText({ frames, rect }) {
  if (location.href !== 'about:blank') throw new Error('Unexpected decoder document');
  const ctx = new OffscreenCanvas(rect.width, rect.height).getContext('2d');
  for (const { at, data } of frames) {
    const bytes = Uint8Array.from(atob(data), c => c.charCodeAt(0));
    const image = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
    ctx.drawImage(image, -Math.ceil(rect.x), -Math.ceil(rect.y));
    image.close();
    const pixels = ctx.getImageData(0, 0, rect.width, rect.height).data;
    let dark = 0, selected = 0;
    for (let i = 0; i < pixels.length; i += 4) {
      if (pixels[i] < 110) dark++;
      // Require the selected row behind the text. The fixture also has
      // unrelated form controls beneath the chooser.
      if (pixels[i] === rect.rgb[0] && pixels[i + 1] === rect.rgb[1] && pixels[i + 2] === rect.rgb[2]) selected++;
    }
    if (dark > 25 && selected > pixels.length / 8) return at;
  }
  return null;
}

export async function measureReveal(site, variant, rounds, warmups) {
  const decoder = await site.context().newPage();
  await site.bringToFront();
  await routeLogin(site.context());
  await site.addInitScript(installFormTimers);
  await site.goto('https://example.test/login', { waitUntil: 'networkidle' });
  const frame = await preloaded(site);
  await frame.waitForFunction(() => document.querySelector('.match:disabled'), null, { polling: 25, timeout: 4000 });
  const field = site.locator('[name=username]');
  await field.click();
  await chooser(site);
  const text = frame.locator('.match .user').first();
  await text.waitFor();
  // Activation in the child can arrive before the parent positions the
  // iframe. Sample the text rectangle only after the first reveal settles.
  const owner = await frame.frameElement();
  await owner.waitForElementState('stable');
  await owner.dispose();
  const rect = await text.boundingBox();
  rect.rgb = await text.evaluate(node => {
    const ctx = new OffscreenCanvas(1, 1).getContext('2d');
    ctx.fillStyle = getComputedStyle(node.closest('.match')).backgroundColor;
    ctx.fillRect(0, 0, 1, 1);
    return Array.from(ctx.getImageData(0, 0, 1, 1).data);
  });
  await site.keyboard.press('Escape');
  await closed(site);
  const cdp = await site.context().newCDPSession(site);
  const frames = [], rows = [];
  cdp.on('Page.screencastFrame', ({ sessionId, metadata, data }) => {
    void cdp.send('Page.screencastFrameAck', { sessionId });
    if (frames.length < 16) frames.push({ at: metadata.timestamp * 1000, data });
  });
  await cdp.send('Page.startScreencast', { format: 'png', everyNthFrame: 1 });
  try {
    for (let i = -warmups; i < rounds; i++) {
      await site.evaluate(() => document.activeElement?.blur());
      await sleep(100);
      if (i === -warmups) {
        const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' });
        assert.equal(await decoder.evaluate(firstText, { frames: [{ at: 0, data }], rect }), null, 'text visible before focus');
      }
      frames.length = 0;
      await field.click();
      await sleep(180);
      const focus = await site.evaluate(() => globalThis.__form.focus);
      const { activated, paint } = await frame.evaluate(() => globalThis.__view);
      assert(activated >= focus, 'missing reactivation');
      const visible = await decoder.evaluate(firstText, { frames: frames.filter(f => f.at >= focus), rect });
      assert.notEqual(visible, null, `${variant} trial ${i}: no visible text in ${frames.length} captured frames`);
      assert(visible >= activated, `${variant} trial ${i}: text visible before activation`);
      if (variant === 'tagged') assert(paint >= activated);
      if (i >= 0) rows.push({ focusToActivate: activated - focus, focusToPixels: visible - focus,
        activateToPixels: visible - activated, ...(variant === 'tagged' && { focusToElement: paint - focus, pixelsToElement: paint - visible }) });
      frames.length = 0;
      await site.keyboard.press('Escape');
      await closed(site);
    }
  } finally {
    await cdp.send('Page.stopScreencast');
    await cdp.detach();
    await decoder.close();
  }
  return rows;
}
