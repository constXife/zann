import { NativeLoginSearch, generate_password } from './wasm/zann_browser.js';
import { SiteIconSearch } from './site-icons.js';
import { LoginStream } from './search.js';
import { PreparedLogins } from './prepared-logins.js';
import { InlineChannel } from './paired.js';
import { withIdentity } from './identity.js';
import { ChooserOpening, verifySender } from './chooser-document.js';
import { readUsage, fillAndRemember } from './usage.js';

// One document-bound chooser. Only privileged injection receives released values.
export class InlineSession {
  constructor(broker, port, ready) {
    this.channel = new InlineChannel(broker);
    this.broker = broker; this.chrome = broker.chrome; this.port = port; this.ready = ready; this.epoch = 0;
    port.onMessage.addListener(message => {
      if (message.type === 'drop') this.dispose();
      else if (message.type === 'close') this.dismiss();
      else if (message.type === 'preload') {
        const epoch = this.epoch;
        void this.preload(message.login === true, epoch).catch(error => {
          if (epoch === this.epoch) this.failure = error;
        });
      } else if (message.type === 'prepare') {
        const cache = this.prepared;
        if (cache?.staged && !cache.claimed && Number.isSafeInteger(message.request)) cache.prepare(message.request);
      } else if (message.type === 'abandon') {
        this.prepared?.abandon(message.request);
      } else if (message.type === 'open') {
        if (this.prepared && !this.prepared.claimed) this.prepared.claim(message.request);
        else this.reset();
        const epoch = this.epoch;
        void this.open(message, epoch).catch(error => this.failed(error, epoch));
      } else if (message.type === 'key' && message.request === this.request && ['ArrowDown', 'ArrowUp', 'Enter'].includes(message.key)) this.picker?.postMessage({ type: 'key', key: message.key });
    });
    port.onDisconnect.addListener(() => { this.dispose(); broker.pages.delete(this); });
  }
  clearSearch() {
    this.abort?.abort(new Error('Suggestions closed.'));
    this.prepared?.close(); this.prepared = null;
    this.stream = null; this.pending = null; this.channel.cancel();
    this.identity = null; this.items = null; this.scope = null;
  }
  dismiss() {
    if (this.prepared?.published && !this.prepared.claimed) return;
    this.reset(this.prepared?.watched && this.prepared.activated && !this.filling);
  }
  reset(retain = false) {
    this.epoch++; this.busy = false; clearTimeout(this.timer);
    if (!retain) this.clearSearch();
    this.filling = false; this.generated = ''; this.selection = null;
    this.failure = null;
    this.awaitingFrame = false;
    const picker = this.picker; this.picker = null;
    this.kind = null; this.request = null;
    picker?.close();
    if (retain) this.prepared.park(picker, this.epoch);
    else if (this.frame) picker?.postMessage({ type: 'reset' });
  }
  invalidate() {
    if (!this.prepared) return;
    this.channel.close();
    if (this.request != null) this.port.postMessage({ type: 'hide', request: this.request });
    this.reset();
  }
  dispose() {
    const frame = this.frame; this.frame = null;
    this.releaseToken();
    this.channel.close(); this.reset(); frame?.disconnect();
  }
  releaseToken() {
    clearTimeout(this.mountTimer);
    if (this.token) this.broker.tokens.delete(this.token);
    this.token = null;
  }
  async preload(login, epoch) {
    await this.bindDocument(epoch);
    if (epoch !== this.epoch) return;
    await this.current(epoch);
    // The iframe remains useful even if storage is unavailable or unpaired.
    try {
      if (!login) return;
      const identity = await this.channel.identity();
      if (epoch !== this.epoch || !identity?.server) return;
      this.beginSearch(identity);
      const prepared = this.prepared = new PreparedLogins(this, epoch);
      return prepared.build().catch(error => {
        if (this.prepared !== prepared || prepared.signal.aborted) return;
        if (prepared.claimed && !prepared.readyAt) return; // present() owns lookup failures
        this.invalidate(); this.failure = error;
      });
    } finally {
      if (epoch === this.epoch) this.mount();
    }
  }
  mount() {
    // The binding belongs to the document. A focus during preload shares the
    // pending navigation, even if the first opening closes before WASM loads.
    if (this.frame || this.token) return;
    this.token = crypto.randomUUID(); this.broker.tokens.set(this.token, this);
    this.mountTimer = setTimeout(() => this.drop(), 10000);
    this.port.postMessage({ type: 'mount', url: `${this.chrome.runtime.getURL('inline.html')}#${this.token}` });
  }
  async bindDocument(epoch) {
    const { page, target } = await this.ready;
    if (epoch !== this.epoch) return;
    this.page = page; this.target = target;
  }
  async current(epoch) {
    if (epoch !== this.epoch) throw new Error('Suggestions changed.');
    await this.page.assertInlineAccess(this.target);
    if (epoch !== this.epoch) throw new Error('Suggestions changed.');
  }
  async open(message, epoch) {
    await this.bindDocument(epoch);
    if (epoch !== this.epoch) return;
    if (!Number.isSafeInteger(message.form) || message.form < 0 || message.form > 200 || !/^[0-9a-f-]{36}$/.test(message.token) || !Number.isSafeInteger(message.request)) throw new Error('Invalid form selection.');
    this.selection = { token: message.token, form: message.form, namespace: 'inline' };
    this.request = message.request;
    // The isolated scan supplies only a hint. For staged rows, checkField
    // verifies it by document-bound injection after admission, before reveal.
    if (this.prepared?.staged && (message.kind === 'login' || message.kind === 'otp')) {
      this.kind = message.kind;
    } else {
      const context = await this.page.fields(this.target, 'context', this.selection);
      if (epoch !== this.epoch) return;
      this.kind = context.kind;
    }
    if (this.kind === 'new-password') this.clearSearch();
    if (!this.pending) await this.startSearch(epoch);
    if (epoch !== this.epoch) return;
    this.timer = setTimeout(() => this.hide(), 60000);
    if (this.frame) return this.attach(this.frame);
    this.awaitingFrame = true;
    this.mount();
  }
  async startSearch(epoch) {
    if (this.kind === 'new-password') return this.current(epoch);
    // Ordinary focus and explicit retry use the same ranked stream as preload.
    const [auth] = await Promise.all([
      this.channel.identity().then(identity => ({ identity }), error => ({ error })),
      this.current(epoch)
    ]);
    if (epoch !== this.epoch) return;
    // Only present() may publish the outcome, including early failures.
    if ('error' in auth) { this.pending = auth; return; }
    this.beginSearch(auth.identity);
  }
  beginSearch(identity) {
    this.identity = identity;
    this.abort = new AbortController();
    this.pending = this.search().catch(error => ({ error }));
  }
  async bind(port) {
    verifySender(port, this.chrome, this.target);
    if (this.frame) throw new Error('Chooser already connected.');
    this.releaseToken();
    this.frame = port;
    port.onDisconnect.addListener(() => {
      if (this.frame !== port) return;
      this.frame = null; this.drop();
    });
    if (this.awaitingFrame) {
      this.awaitingFrame = false;
      return this.attach(port);
    }
    if (this.prepared) return this.prepared.stage();
  }
  async attach(port) {
    const epoch = this.epoch;
    const cache = this.prepared;
    let picker;
    try {
      if (cache?.staged) {
        picker = await cache.admit(this.request);
        if (epoch !== this.epoch) return;
        this.picker = picker;
      } else {
        picker = this.picker = new ChooserOpening(port);
        await picker.identify(new URL(this.target.top.url).origin);
        await this.current(epoch);
      }
    } catch (error) {
      if (epoch === this.epoch) { this.drop(); this.failure = error; }
      return;
    }
    // Staged rows stay inert until the revision and current field are verified.
    if (!this.prepared?.staged) this.port.postMessage({ type: 'show', request: this.request });
    picker.listen(message => {
      if (this.picker !== picker) return;
      if (message.type === 'close') { this.hide(); return; }
      if (message.type === 'size') {
        if (Number.isInteger(message.height) && message.height >= 56 && message.height <= 320) this.port.postMessage({ type: 'resize', request: this.request, height: message.height });
        return;
      }
      if (this.busy) return;
      this.busy = true;
      void this.action(message, epoch).catch(error => this.failed(error, epoch)).finally(() => { if (epoch === this.epoch) this.busy = false; });
    });
    this.busy = true;
    this.picker.postMessage({ type: 'context', host: new URL(this.target.top.url).host, kind: this.kind });
    try { await this.present(epoch); }
    catch (error) { this.failed(error, epoch); }
    finally { if (epoch === this.epoch) this.busy = false; }
  }
  async search() {
    const { signal } = this.abort;
    const identity = this.identity;
    const native = await this.channel.acquire(identity, signal);
    signal.throwIfAborted();
    // Focus won the handshake race. This is a fresh foreground query,
    // so there is no cached result to watch or revalidate.
    if (this.prepared?.claimed) this.prepared = null;
    this.stream = new LoginStream(native, new NativeLoginSearch(JSON.stringify(this.target.context)), {
      siteIcons: new SiteIconSearch(this.target.top.url), assertCurrent: () => this.page.assertInlineAccess(this.target), retain: true,
      usage: () => readUsage(this.chrome, identity, navigator.locks), server: identity.server, signal
    });
    return this.stream.page();
  }
  async present(epoch) {
    if (this.kind === 'new-password') { this.picker.postMessage({ type: 'new-password' }); return; }
    if (!this.prepared?.staged) this.picker.postMessage({ type: 'loading' });
    const result = await this.pending;
    if (epoch !== this.epoch) return;
    const prepared = this.prepared;
    await Promise.all([this.checkField(epoch), prepared && !result.error && prepared.validate(result)]);
    if (epoch !== this.epoch) return;
    if ('error' in result) throw result.error;
    const cache = this.prepared ??= new PreparedLogins(this, epoch);
    if (!prepared) cache.watchForeground(result.revision);
    cache.renderer = this.picker;
    cache.activated = true;
    if (cache.staged) {
      this.picker.postMessage({ type: 'activate' });
      this.port.postMessage({ type: 'show', request: this.request, height: prepared.height });
    } else this.picker.postMessage({ type: 'matches', items: result.items, total: result.total });
    this.channel.completed();
    const stream = this.stream;
    stream.resume();
    if (cache.published) return;
    cache.published = true;
    this.items = new Map(result.items.map(item => [item.item_id, item])); this.scope = result.scope;
    void stream.background(result, page => {
      for (const item of page.items) this.items.set(item.item_id, item);
      cache.renderer.postMessage({ type: 'append', items: page.items });
    }, icons => cache.renderer.postMessage({ type: 'icons', icons })).catch(error => {
      if (stream !== this.stream) return;
      if (cache.activated) this.failed(error, this.epoch);
      else cache.discard(error);
    });
  }
  async checkField(epoch) {
    if (epoch !== this.epoch) throw new Error('Suggestions changed.');
    const context = await this.page.fields(this.target, 'context', this.selection);
    await this.current(epoch);
    if (context.kind !== this.kind) throw new Error('Focused field changed. Reopen suggestions.');
  }
  async action(message, epoch) {
    if (message.type === 'fill') { this.filling = true; await this.stream?.pause(); }
    await this.checkField(epoch);
    if (message.type === 'retry') {
      this.filling = false; this.clearSearch(); this.generated = ''; this.failure = null;
      await this.startSearch(epoch);
      if (epoch === this.epoch) await this.present(epoch);
      return;
    }
    if (message.type === 'generate') {
      if (this.kind !== 'new-password') throw new Error('Select a new-password field to generate a password.');
      this.generated = generate_password(24, true);
      this.picker.postMessage({ type: 'generated', length: 24 }); return;
    }
    if (message.type === 'use-generated') {
      if (this.kind !== 'new-password' || !this.generated) throw new Error('Generate a password in a new-password field first.');
      try { await this.page.fields(this.target, 'generate', { ...this.selection, value: this.generated }); }
      finally { this.generated = ''; }
    } else if (message.type === 'fill') {
      if (this.kind !== 'login' && this.kind !== 'otp') throw new Error('Select a login or one-time-code field.');
      const item = this.items?.get(message.item_id);
      if (!item) throw new Error('Login is no longer selected.');
      const identity = this.identity, { signal } = this.abort;
      await withIdentity(this.chrome, identity, navigator.locks, () => this.current(epoch));
      const native = await this.channel.acquire(identity, signal);
      const scope = this.scope;
      const reply = await native.request({ method: 'fill', context: this.target.context, item_id: item.item_id, gesture: true, include_totp: this.kind === 'otp' });
      try {
        await this.current(epoch);
        if (reply.status !== 'filled') throw new Error('Unexpected fill reply.');
        await fillAndRemember(this.chrome, identity, navigator.locks, scope, item.item_id, async () => {
          try {
            if (this.kind === 'otp') {
              if (!reply.totp) throw new Error('У этой записи нет кода 2FA. Выберите другую запись.');
              // The existing signed fill contract returns password + optional code.
              // In OTP context only the code reaches DOM; the unused value is cleared.
              reply.value = '';
              await this.page.fields(this.target, 'otp', { ...this.selection, totp: reply.totp });
            } else await this.page.fields(this.target, 'fill', { ...this.selection, value: reply.value, username: item.username });
          } finally { reply.value = ''; reply.totp = null; }
        });
      } finally { reply.value = ''; reply.totp = null; }
    } else throw new Error('Unknown chooser action.');
    await this.current(epoch);
    if (message.type === 'fill') {
      this.channel.completed();
      this.filling = false;
      this.prepared.usageChanged();
    }
    this.hide();
  }
  failed(error, epoch) {
    if (epoch !== this.epoch) return;
    // Terminal UI boundary: preserve Error/source, never emit bodies or secrets.
    if (this.prepared?.staged && !this.prepared.activated) {
      this.hide(); this.failure = error; return;
    }
    this.failure = error;
    this.channel.close(); this.clearSearch(); this.generated = '';
    this.picker?.postMessage({ type: 'error', message: error.message, code: error.code });
  }
  disable() { this.port.postMessage({ type: 'disabled' }); this.dispose(); this.port.disconnect(); }
  drop() {
    const request = this.request;
    this.dispose();
    this.port.postMessage({ type: 'drop', request });
  }
  hide() { this.port.postMessage({ type: 'hide', request: this.request }); this.dismiss(); }
}
