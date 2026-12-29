import test from 'node:test';
import assert from 'node:assert/strict';
import { ChooserOpening } from '../src/chooser-document.js';

function port() {
  const listeners = new Set();
  return {
    listeners, onMessage: { addListener: fn => listeners.add(fn), removeListener: fn => listeners.delete(fn) },
    postMessage(message) { this.last = message; },
    deliver(message) { for (const receive of listeners) receive(message); }
  };
}
const origin = 'https://example.test';

test('each opening requires exactly its browser-reported top ancestor', async () => {
  for (const origins of [[origin], [], ['https://evil.test'], [origin, origin], null]) {
    const frame = port();
    const pending = new ChooserOpening(frame).identify(origin);
    frame.deliver({ ...frame.last, type: 'ancestry', origins });
    if (origins?.length === 1 && origins[0] === origin) await pending;
    else await assert.rejects(pending, /parent changed/);
    assert.equal(frame.listeners.size, 0);
  }
});

test('a retained port rejects prior ancestry, selection and close messages', async () => {
  const frame = port();
  const first = new ChooserOpening(frame);
  const canceled = first.identify(origin);
  first.close();
  await assert.rejects(canceled, /disconnected/);
  assert.equal(frame.listeners.size, 0);
  const next = new ChooserOpening(frame);
  const pending = next.identify(origin);
  assert.notEqual(next.id, first.id);
  frame.deliver({ opening: first.id, type: 'ancestry', origins: [] });
  frame.deliver({ opening: next.id, type: 'ancestry', origins: [origin] });
  await pending;
  const events = [];
  next.listen(message => events.push(message.type));
  for (const type of ['fill', 'close', 'size', 'retry']) frame.deliver({ opening: first.id, type });
  frame.deliver({ opening: next.id, type: 'size' });
  next.close();
  assert.deepEqual(events, ['size']);
  assert.equal(frame.listeners.size, 0);
});
