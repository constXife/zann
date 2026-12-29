// These probes run only in the temporary benchmark copy. Never collect
// request bodies, URLs, identities, DOM text, native packets or field values.
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

function timers() {
  const spans = globalThis.__times ??= [];
  const now = () => performance.timeOrigin + performance.now();
  function wrap(type, method, label = method) {
    const original = type.prototype[method];
    if (!original) throw new Error('Missing timed method: ' + method);
    type.prototype[method] = async function (...args) {
      const key = typeof label === 'function' ? label(...args) : label;
      const start = now();
      try { return await original.apply(this, args); }
      finally { spans.push({ key: this.role === 'observer' ? 'observer_' + key : key, start, end: now() }); }
    };
  }
  return { wrap, spans, now };
}

function nativeTimers() {
  const { wrap } = timers();
  wrap(NativeConnection, 'connect');
  wrap(NativeConnection, 'next', 'receive');
  wrap(NativeConnection, 'request', ({ method }) =>
    ['query', 'login_page', 'login_revision', 'pair_status', 'site_icons', 'fill'].includes(method) ? method : 'other');
}

function sessionTimers() {
  const { wrap } = timers();
  wrap(ChooserOpening, 'identify');
  wrap(PreparedLogins, 'checkPairing');
  for (const method of ['open', 'bind', 'attach', 'current', 'search', 'action', 'checkField']) {
    wrap(InlineSession, method);
  }
}

function listTimers(tagRepeat) {
  const { now } = timers();
  const view = globalThis.__view = { origin: performance.timeOrigin, render: 0 };
  new PerformanceObserver(list => {
    for (const entry of list.getEntries()) {
      if (entry.identifier === 'first-login-' + view.render && entry.renderTime > 0 && !view.paint) {
        view.paint = performance.timeOrigin + entry.renderTime;
      }
    }
  }).observe({ type: 'element', buffered: true });
  // Element Timing only records each text node once. Tag a fresh copy of
  // just the first text span in the disposable benchmark build on reuse.
  const activate = VirtualLoginList.prototype.activate;
  const park = VirtualLoginList.prototype.park;
  let parked = false;
  VirtualLoginList.prototype.park = function () {
    parked = true;
    park.call(this);
  };
  VirtualLoginList.prototype.activate = function () {
    activate.call(this);
    if (!parked) {
      view.mark = now();
      performance.mark('zann-list-dom');
      return;
    }
    parked = false;
    view.activated = now();
    if (!tagRepeat) return;
    view.start = view.activated;
    view.render++; delete view.paint;
    const text = this.layer.querySelector('.user');
    const copy = text.cloneNode(true);
    copy.setAttribute('elementtiming', 'first-login-' + view.render);
    text.replaceWith(copy);
    view.mark = view.dom = now();
    performance.mark('zann-list-dom');
  };
  const setModel = VirtualLoginList.prototype.setModel;
  VirtualLoginList.prototype.setModel = function (...args) {
    const navigation = performance.getEntriesByType('navigation')[0];
    view.responseEnd = navigation.responseEnd;
    view.interactive = navigation.domInteractive;
    view.render++; delete view.paint; delete view.complete; delete view.icons;
    view.start = now();
    setModel.apply(this, args);
    view.dom = now();
    view.initial = this.model.total();
    if (view.initial === this.expected) view.complete = view.dom;
    this.layer.querySelector('.user')?.setAttribute('elementtiming', 'first-login-' + view.render);
  };
  for (const action of ['append', 'addIcons']) {
    const apply = VirtualLoginList.prototype[action];
    VirtualLoginList.prototype[action] = function (...args) {
      apply.apply(this, args);
      if (action === 'addIcons') view.icons = now();
      else if (this.model.total() === this.expected) view.complete = now();
    };
  }
  // The chooser resets on fill. Emit only the trusted event timestamp,
  // in the bubbling phase after the chooser has dispatched the action.
  document.addEventListener('click', event => {
    if (event.isTrusted && event.target.closest('.match')) {
      console.debug('zann-bench-click ' + (performance.timeOrigin + event.timeStamp));
    }
  });
}

export async function instrument(directory, tagRepeat = true) {
  if (process.argv.includes('--early-focus')) {
    // Exercise the race deterministically in the temporary fixture only.
    const file = path.join(directory, 'content.js');
    const source = await readFile(file, 'utf8');
    const mount = 'root.append(picker);';
    if (!source.includes(mount)) throw new Error('Missing iframe mount probe');
    await writeFile(file, source.replace(mount, mount + " document.querySelector('[name=username]').focus();"));
  }
  const files = [
    ['native.js', nativeTimers],
    ['inline-session.js', sessionTimers],
    ['login-list.js', listTimers],
    ['browser.js', function () { timers().wrap(BrowserPage, 'frames'); }],
    ['site-icons.js', function () { timers().wrap(SiteIconSearch, 'capture', 'icons'); }]
  ];
  for (const [name, probe] of files) {
    await appendFile(path.join(directory, name), '\n' + timers.toString() + '\n;(' + probe.toString() + ')(' + (probe === listTimers ? JSON.stringify(tagRepeat) : '') + ');\n');
  }
  for (const surface of ['popup.js', 'inline.js']) {
    const file = path.join(directory, surface);
    const source = await readFile(file, 'utf8');
    if (!source.includes('await init();')) throw new Error('Missing WASM initialization probe');
    await writeFile(file, source.replace('await init();', 'globalThis.__view.init = performance.now(); await init(); globalThis.__view.wasm = performance.now() - globalThis.__view.init;'));
  }
  const filename = path.join(directory, 'inline-session.js');
  const code = await readFile(filename, 'utf8');
  const marker = "cache.activated = true;";
  if (!code.includes(marker)) throw new Error('Missing match delivery probe');
  await writeFile(filename, code.replace(marker, "globalThis.__sent = performance.timeOrigin + performance.now(); " + marker));
}

// Sample separately from focus-to-render so the probe cannot drive the
// compositor while the chooser is being revealed.
export async function frameInterval() {
  if (document.hidden || !document.hasFocus()) throw new Error('Benchmark page lost focus');
  const frames = [];
  for (let i = 0; i < 10; i++) frames.push(await new Promise(requestAnimationFrame));
  return frames.slice(1).map((t, i) => t - frames[i]).sort((a, b) => a - b)[4];
}

export async function displayInfo(site) {
  const session = await site.context().browser().newBrowserCDPSession();
  try {
    const { gpu } = await session.send('SystemInfo.getInfo');
    const { gpu_compositing, rasterization } = gpu.featureStatus;
    const viewport = await site.evaluate(() => [innerWidth, innerHeight, devicePixelRatio]);
    return { viewport, renderer: gpu.auxAttributes.glRenderer, gpu_compositing, rasterization };
  } finally { await session.detach(); }
}

export function installFormTimers() {
  const form = globalThis.__form = {};
  document.addEventListener('pointerdown', event => {
    if (event.isTrusted && event.target.name === 'username') form.pointer = performance.timeOrigin + event.timeStamp;
  }, true);
  document.addEventListener('focusin', event => {
    if (event.isTrusted && event.target.name === 'username') form.focus = performance.timeOrigin + event.timeStamp;
  }, true);
  document.addEventListener('input', event => {
    if (event.target.name !== 'password') return;
    form.input = performance.timeOrigin + performance.now();
    // The input has no Element Timing entry. Sample the task immediately
    // following its next animation frame, not the display's presentation time.
    if (document.hidden) return;
    requestAnimationFrame(() => {
      const channel = new MessageChannel();
      channel.port1.onmessage = () => {
        form.frame = performance.timeOrigin + performance.now();
        channel.port1.close(); channel.port2.close();
      };
      channel.port2.postMessage(null);
    });
  });
}
