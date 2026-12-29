// Chrome omits extension-origin frames from webNavigation. Each opening of
// the document gets a fresh challenge on the same Chrome-bound runtime port.
export function verifySender(port, chrome, target) {
  const sender = port.sender;
  if (sender.id !== chrome.runtime.id || sender.tab?.id !== target.tabId ||
      !sender.documentId || !Number.isInteger(sender.frameId) || sender.frameId <= 0 ||
      !sender.url.startsWith('chrome-extension://') || new URL(sender.url).pathname !== '/inline.html') {
    throw new Error('Untrusted chooser document.');
  }
}

export class ChooserOpening {
  constructor(port) {
    this.port = port;
    this.id = crypto.randomUUID();
  }
  postMessage(message) {
    this.port.postMessage({ ...message, opening: this.id });
  }
  async identify(expectedOrigin, preparation) {
    let timer;
    try {
      await new Promise((resolve, reject) => {
        this.cancel = () => reject(new Error('Chooser disconnected.'));
        this.listen(message => {
          if (message.type !== 'ancestry') return;
          if (!Array.isArray(message.origins) || message.origins.length !== 1 || message.origins[0] !== expectedOrigin) {
            reject(new Error('Chooser parent changed.'));
          } else resolve();
        });
        timer = setTimeout(() => reject(new Error('Chooser identification timed out.')), 4500);
        this.postMessage({ type: 'identify', preparation });
      });
    } finally {
      clearTimeout(timer);
      this.cancel = null;
      this.unlisten();
    }
  }
  listen(receive) {
    this.listener = message => {
      if (message.opening === this.id) receive(message);
    };
    this.port.onMessage.addListener(this.listener);
  }
  unlisten() {
    if (this.listener) this.port.onMessage.removeListener(this.listener);
    this.listener = null;
  }
  close() {
    this.unlisten();
    this.cancel?.();
  }
}
