// One document-local result set. The request channel may expire while the
// renderer and the independent, notification-only subscription are idle.
import { ChooserOpening } from './chooser-document.js';
import { pairedConnection } from './paired.js';
import { withIdentity } from './identity.js';

export class PreparedLogins {
  constructor(session, epoch) {
    this.session = session;
    this.epoch = epoch;
    this.signal = session.abort.signal;
    this.identity = session.identity;
    this.origin = new URL(session.target.top.url);
  }

  async build() {
    const session = this.session;
    const first = await session.pending;
    this.signal.throwIfAborted();
    if (session.prepared !== this) return;
    if (first.error) throw first.error;
    const stream = session.stream;
    // At this point all directory cursors have been consumed. Only ranked
    // row IDs and the first page remain. No later pages before activation.
    this.readyAt = performance.now();
    const watch = this.subscribe(first.revision);
    // If focus already arrived, the subscription itself checks the current
    // version after focus, leaving the one-use icon grant intact.
    if (this.claimed) this.focusCheck = watch;
    const icons = this.claimed ? undefined : (stream.preparedIcons = stream.icons(first));
    const [, pixels] = await Promise.all([watch, icons]);
    this.signal.throwIfAborted();
    if (this.claimed) return;
    this.first = first;
    this.icons = pixels ?? [];
    session.channel.completed();
    await this.stage();
  }

  async subscribe(revision) {
    const { chrome } = this.session;
    const watcher = await pairedConnection(chrome, this.identity, this.signal, 'observer');
    if (this.signal.aborted) { watcher.close(); this.signal.throwIfAborted(); }
    this.watcher = watcher;
    const reply = await watcher.request({ method: 'login_revision', revision, watch: true });
    this.signal.throwIfAborted();
    if (reply.status !== 'login_revision' || !reply.current || watcher.closed) throw new Error('Vault changed during preload.');
    this.watched = true;
    watcher.observe(() => {
      if (!this.signal.aborted) this.session.invalidate();
    });
  }

  async stage() {
    const { frame } = this.session;
    if (!frame || !this.first || this.claimed || this.renderer) return;
    const renderer = this.renderer = new ChooserOpening(frame);
    try { await renderer.identify(this.origin.origin, 'stage'); }
    catch (error) {
      if (this.claimed || this.signal.aborted) return;
      throw error;
    }
    await this.session.current(this.epoch);
    if (this.claimed || this.signal.aborted) return;
    renderer.listen(message => {
      if (message.type === 'staged' && !this.claimed) {
        this.height = message.height;
        this.staged = renderer.id;
        this.refresh();
      }
    });
    renderer.postMessage({ type: 'stage', host: this.origin.host, items: this.first.items, total: this.first.total, icons: this.icons });
  }

  // Foreground queries may also seed the cache once the observer is live.
  watchForeground(revision) {
    this.claimed = true;
    void this.subscribe(revision).catch(error => this.discard(error));
  }

  discard(error) {
    if (this.signal.aborted) return;
    this.session.invalidate();
    this.session.failure = error;
  }

  park(picker, epoch) {
    this.epoch = epoch;
    this.claimed = false;
    this.activated = false;
    this.renderer = picker;
    this.staged = picker.id;
    this.readyAt = performance.now();
    this.session.stream.pause();
    picker.postMessage({ type: 'park' });
    this.refresh();
  }

  usageChanged() {
    this.dirty = true;
    if (!this.claimed && this.staged) this.refresh();
  }

  refresh() {
    if (!this.dirty || this.updating) return;
    this.updating = this.rank().catch(error => this.discard(error))
      .finally(() => { this.updating = null; });
  }

  async rank() {
    const { stream } = this.session;
    while (this.dirty) {
      this.dirty = false;
      await stream.step;
      this.signal.throwIfAborted();
      const usage = await stream.usage(stream.scope);
      try {
        this.signal.throwIfAborted();
        const positions = stream.search.ranked_positions(usage, this.identity.server);
        this.renderer.postMessage({ type: 'reorder', positions: Array.from(positions) });
      } finally { usage.free(); }
    }
  }

  // Rotate the inert iframe's opening ID on the same ordered port. Reorders
  // and resets must use that ID even when a press never produces focus.
  prepare(request) {
    this.renderer.close();
    const picker = this.renderer = new ChooserOpening(this.session.frame);
    const ancestry = picker.identify(this.origin.origin, this.staged);
    this.staged = picker.id;
    // A rejected speculative check can precede the focus message.
    const checks = Promise.all([ancestry, this.checkPairing()])
      .then(() => null, error => ({ error }));
    this.attempt = { request, checks };
  }

  abandon(request) {
    if (this.claimed || !this.attempt || this.attempt.request !== request) return;
    this.renderer.close();
    this.attempt = null;
  }

  claim(request) {
    this.claimed = true;
    if (this.attempt && this.attempt.request === request) return;
    this.attempt = null;
    this.renderer?.close();
  }

  async admit(request) {
    // Keyboard and icon openings start their own checks at admission.
    if (!this.attempt) this.prepare(request);
    const { checks } = this.attempt;
    this.attempt = null;
    const [failure] = await Promise.all([checks, this.updating, this.session.stream.step]);
    if (failure) throw failure.error;
    this.signal.throwIfAborted();
    return this.renderer;
  }

  checkPairing() {
    return withIdentity(this.session.chrome, this.identity, navigator.locks, () => this.signal.throwIfAborted());
  }

  async validate(first) {
    const { channel, stream } = this.session;
    // A notification can still be queued at focus. Require a fresh,
    // authenticated revision check before the parent may reveal the frame.
    await Promise.all([stream.pause(), this.session.current(this.epoch), !this.staged && this.checkPairing()]);
    const native = await channel.acquire(this.identity, this.signal);
    if (this.focusCheck) { await this.focusCheck; this.focusCheck = null; }
    else {
      const reply = await native.request({ method: 'login_revision', revision: first.revision, watch: false });
      if (reply.status !== 'login_revision' || !reply.current) throw new Error('Vault changed. Reopen suggestions.');
    }
    this.signal.throwIfAborted();
    stream.connection = native;
    stream.iconsRendered = Boolean(this.staged);
    // A page already in flight at dismissal still counts towards the
    // search deadline. Never move the elapsed clock behind its acceptance.
    stream.started += performance.now() - Math.max(this.readyAt, stream.acceptedAt);
    // Resume after assigning the new renderer.
  }

  close() {
    this.renderer?.close();
    if (this.session.frame && this.renderer !== this.session.picker) this.renderer?.postMessage({ type: 'reset' });
    this.watcher?.close();
  }
}
