import { NativeClient, channel_idle_timeout_ms } from './wasm/zann_browser.js';
import { existingIdentity, withIdentity } from './identity.js';
import { NativeConnection } from './native.js';
export async function pairedConnection(chrome, identity, signal, role) {
  if (!identity?.server) throw new Error('Pair with Zann using the toolbar first.');
  signal?.throwIfAborted();
  const connection = new NativeConnection(chrome, new NativeClient(identity.seed, identity.server), role);
  const cancel = () => connection.close(signal.reason);
  signal?.addEventListener('abort', cancel, { once: true });
  try {
    await connection.connect();
    const reply = await connection.request({ method: 'pair_status' });
    if (reply.status !== 'paired') throw new Error('Connect this browser using a new code from Zann.');
    return connection;
  } catch (error) { connection.close(); throw error; }
  finally { signal?.removeEventListener('abort', cancel); }
}

// One ordinary RPC transport per document controller. The daemon owns idle
// expiry and disconnects the host. Never keep a channel alive with pings.
export class InlineChannel {
  #pair = null;

  constructor(broker) { this.broker = broker; }

  #live() {
    if (!this.#pair?.native) return this.#pair;
    const { native } = this.#pair;
    // Measure conservatively from dispatch. The disconnect notification may
    // still be queued when Chrome wakes the worker for a new opening.
    if (native.closed || performance.now() - native.lastRequest.at >= channel_idle_timeout_ms()) this.close();
    return this.#pair;
  }
  identity() {
    const pair = this.#live();
    if (!pair) return existingIdentity(this.broker.chrome, navigator.locks);
    return withIdentity(this.broker.chrome, pair.identity, navigator.locks, () => pair.identity);
  }
  #start(identity) {
    // Publish the pending handshake immediately. Focus can join it without
    // delaying iframe admission or launching a second native process.
    const pair = this.#pair = { identity, reusable: false, controller: new AbortController() };
    pair.connection = this.#connect(pair);
    return pair;
  }
  async #connect(pair) {
    const { signal } = pair.controller;
    try {
      const native = await pairedConnection(this.broker.chrome, pair.identity, signal);
      if (signal.aborted) { native.close(); signal.throwIfAborted(); }
      pair.native = native;
      native.port.onDisconnect.addListener(() => {
        if (this.#pair === pair) this.#pair = null;
      });
      return native;
    } finally {
      if (!pair.native && this.#pair === pair) this.#pair = null;
    }
  }
  async acquire(identity, signal) {
    signal.throwIfAborted();
    const pair = this.#live() ?? this.#start(identity);
    if (pair.identity !== identity) throw new Error('Pairing changed. Reopen suggestions.');
    pair.reusable = false;
    const native = await pair.connection;
    signal.throwIfAborted();
    return native;
  }
  // A claimed channel cannot be retained until publication or successful fill.
  completed() { if (this.#pair) this.#pair.reusable = true; }
  cancel() { if (!this.#pair?.reusable) this.close(); }
  close() {
    const pair = this.#pair;
    this.#pair = null;
    pair?.controller.abort(new Error('Suggestions closed.'));
    pair?.native?.close();
  }
}
