// Rust owns the directory, global ordering, page validation and limits. Only
// one native exchange runs at a time. An explicit action can pause the stream
// without waiting for favicon capture or the remaining login pages.
export class LoginStream {
  constructor(connection, search, { siteIcons, assertCurrent, usage, server, signal, retain = false }) {
    Object.assign(this, { connection, search, siteIcons, assertCurrent, usage, server, signal, retain });
    this.started = performance.now();
    this.loaded = 0;
    signal.addEventListener('abort', () => {
      if (this.inFlight) this.connection.close(signal.reason);
      this.resume();
      this.free();
    }, { once: true });
  }
  free() {
    this.search?.free(); this.search = null;
    this.history?.free(); this.history = null;
  }
  pause() {
    this.paused ??= new Promise(resolve => { this.release = resolve; });
    return this.step;
  }
  resume() {
    this.release?.(); this.paused = this.release = null;
  }
  async exchange(request) {
    this.signal.throwIfAborted();
    this.inFlight = true;
    try {
      const reply = await this.connection.request(request);
      this.signal.throwIfAborted();
      await this.assertCurrent();
      this.signal.throwIfAborted();
      return reply;
    } finally { this.inFlight = false; }
  }
  async page() {
    let result;
    do {
      await this.assertCurrent();
      this.signal.throwIfAborted();
      const request = JSON.parse(this.search.request(performance.now() - this.started));
      const reply = await this.exchange(request);
      if (reply.status !== 'matches') throw new Error('Unexpected login query reply.');
      if (!this.history) {
        this.scope = reply.page.scope;
        this.history = await this.usage(this.scope);
        if (this.signal.aborted) { this.free(); this.signal.throwIfAborted(); }
      }
      this.acceptedAt = performance.now();
      result = JSON.parse(this.search.accept_page(JSON.stringify(reply.page), this.acceptedAt - this.started, this.history, this.server));
    } while (!result);
    this.loaded += result.items.length;
    if (this.loaded === result.total) {
      this.history.free(); this.history = null;
      if (!this.retain) this.free();
    }
    return result;
  }
  async background(first, append, icons) {
    let page = first;
    try {
      for (;;) {
        const updates = page === first && this.preparedIcons ? await this.preparedIcons : await this.icons(page);
        this.signal.throwIfAborted();
        if (updates && !(page === first && this.iconsRendered)) icons(updates);
        if (this.loaded === page.total) return;
        if (this.paused) await this.paused;
        this.signal.throwIfAborted();
        this.step = this.page();
        page = await this.step;
        this.step = null;
        this.signal.throwIfAborted();
        append(page);
      }
    } finally { if (!this.retain) this.free(); }
  }
  async icons(page) {
    const last = this.connection.lastRequest;
    const captures = await this.siteIcons.capture(page.items, this.signal);
    if (this.paused) await this.paused;
    this.signal.throwIfAborted();
    // Only the exchange immediately following a match page may use its grant.
    if (!captures || this.connection.lastRequest !== last) return;
    this.step = this.collect(captures);
    try { return await this.step; }
    finally { this.step = null; }
  }
  async collect(captures) {
    await this.assertCurrent();
    const reply = await this.exchange({ method: 'site_icons', captures });
    if (reply.status !== 'site_icons') throw new Error('Unexpected site icon reply.');
    return Object.entries(reply.icons);
  }
}
