// Built as a classic isolated-world script alongside the shared bounded adapter.
export function installInline(fields, keyIcon) {
  const installed = '__zannInlineController';
  const hostId = `zann-inline-${chrome.runtime.id}`;
  if (globalThis[installed]?.url === location.href && globalThis[installed].hostId === hostId && globalThis[installed].valid()) return;
  globalThis[installed]?.();
  document.getElementById(hostId)?.remove();
  let pagePort, host, root, icon, picker, anchor, request = 0, raf, observed, open = false, pickerHeight;
  const topURL = location.href;
  const command = operation => ({ operation, namespace: 'inline', topURL, frameURL: topURL });
  // Observe only until we find a candidate. Coalesce changes on pages that
  // build forms dynamically, including inside the scanner's open shadow roots.
  let rescan, pointer, requireFocus;
  const discovery = new MutationObserver(() => {
    rescan ??= setTimeout(detect, 200);
  });
  function stopDiscovery() {
    discovery.disconnect(); clearTimeout(rescan); rescan = null;
  }
  function detect() {
    stopDiscovery();
    if (document.visibilityState !== 'visible' || open || picker) return;
    const result = fields(command('detect'));
    if (!result.ok) return;
    if (result.found) {
      if (connect()) pagePort.postMessage({ type: 'preload', login: result.login });
      return;
    }
    const attributeFilter = ['type', 'autocomplete'];
    if (result.concealed) attributeFilter.push('hidden', 'disabled', 'readonly', 'inert', 'class', 'style', 'open');
    for (const node of result.roots) discovery.observe(node, { childList: true, subtree: true, attributeFilter });
  }
  function position() {
    if (raf) cancelAnimationFrame(raf);
    raf = null;
    if (!anchor?.isConnected || !anchor.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) || location.href !== topURL) { close(); return; }
    const r = anchor.getBoundingClientRect();
    if (r.width < 44 || r.height < 20 || r.bottom < 0 || r.top > innerHeight) { close(); return; }
    icon.style.cssText = `position:fixed;left:${Math.max(r.left, r.right - 28)}px;top:${r.top + Math.max(0, (r.height - 24) / 2)}px;width:24px;height:24px;padding:4px;display:grid;place-items:center;pointer-events:auto;border:0;border-radius:5px;background:transparent;color:light-dark(#006e53,#65dcb6);`;
    if (picker && !picker.inert) {
      const width = Math.min(Math.max(Math.round(r.width), 260), 400, innerWidth - 16), height = Math.min(pickerHeight, innerHeight - 16);
      const below = r.bottom + height + 8 <= innerHeight;
      const y = below ? r.bottom + 8 : r.top >= height + 8 ? r.top - height - 8 : Math.max(8, innerHeight - height - 8);
      const x = Math.max(8, Math.min(r.left, innerWidth - width - 8));
      if (picker.style.visibility === 'hidden') {
        Object.assign(picker.style, {
          visibility: 'visible', willChange: 'transform, opacity', borderRadius: '12px',
          boxShadow: '0 8px 30px #0003', colorScheme: 'light dark'
        });
      }
      Object.assign(picker.style, {
        transform: `translate(${x}px, ${y}px)`, width: `${width}px`, height: `${height}px`,
        opacity: '1', pointerEvents: 'auto'
      });
    }
  }
  function schedule() { if (!raf) raf = requestAnimationFrame(position); }
  function close() {
    if (!open) return;
    request++; open = false; observed?.disconnect(); observed = null;
    // Keep the layer hint and viewport after a reveal. A cancelled first
    // opening leaves the original hidden preload untouched.
    if (picker) {
      picker.inert = true;
      if (picker.style.visibility === 'visible') picker.style.opacity = '0';
      picker.style.pointerEvents = 'none';
    }
    icon?.setAttribute('aria-expanded', 'false');
    fields(command('clear'));
    pagePort?.postMessage({ type: 'close' });
  }
  function drop() {
    pointer = null;
    close(); picker?.remove(); picker = null;
    pagePort?.postMessage({ type: 'drop' });
  }
  function mount() {
    if (host?.isConnected) return;
    if (picker) drop();
    host = document.createElement('div');
    host.id = hostId;
    host.style.cssText = 'all:initial!important;position:fixed!important;left:0!important;top:0!important;width:0!important;height:0!important;z-index:2147483647!important;pointer-events:none!important;color-scheme:light dark!important;';
    root = host.attachShadow({ mode: 'closed' });
    icon = document.createElement('button'); icon.type = 'button'; icon.append(keyIcon(document));
    icon.style.display = 'none';
    icon.setAttribute('aria-label', 'Zann — подходящие логины'); icon.setAttribute('aria-expanded', 'false');
    icon.addEventListener('mousedown', e => { if (e.isTrusted) e.preventDefault(); });
    icon.addEventListener('click', e => { if (e.isTrusted) { if (open) close(); else show(anchor, false); } });
    root.append(icon); document.documentElement.append(host);
  }
  function connect() {
    if (pagePort) return true;
    try { pagePort = chrome.runtime.connect({ name: 'zann-field' }); }
    catch (error) {
      if (error.message !== 'Extension context invalidated.') throw error;
      // Chrome revoked this script instance on extension reload. Remove its
      // owned UI/listeners; a new packaged instance owns future interactions.
      destroy(); return false;
    }
    const port = pagePort;
    port.onDisconnect.addListener(() => {
      if (pagePort !== port) return;
      pagePort = null; navigated();
    });
    pagePort.onMessage.addListener(message => {
      if (pagePort !== port) return;
      if (message.type === 'disabled') { pagePort = null; destroy(); return; }
      if (message.type === 'drop') {
        picker?.remove(); picker = null;
        if (message.request === request) close();
        return;
      }
      if (message.type === 'mount') {
        if (document.visibilityState !== 'visible' || location.href !== topURL) { drop(); return; }
        mount();
        picker = document.createElement('iframe'); pickerHeight = 72;
        picker.inert = true;
        picker.style.cssText = `position:fixed;left:0;top:0;width:${Math.min(320, innerWidth - 16)}px;height:${pickerHeight}px;border:0;visibility:hidden;pointer-events:none`;
        picker.src = message.url;
        picker.title = 'Zann — подсказки автозаполнения'; picker.referrerPolicy = 'no-referrer';
        root.append(picker);
        return;
      }
      if (message.request !== request || !open || !anchor?.isConnected) return;
      if (message.type === 'hide') { close(); return; }
      if (message.type === 'show') {
        if (requireFocus && !anchor.matches(':focus')) { close(); return; }
        if (Number.isInteger(message.height) && message.height >= 56 && message.height <= 320) pickerHeight = message.height;
        picker.inert = false;
        icon.setAttribute('aria-expanded', 'true'); position(); return;
      }
      if (message.type === 'resize' && Number.isInteger(message.height) && message.height >= 56 && message.height <= 320) {
        if (message.height !== pickerHeight) { pickerHeight = message.height; position(); }
        return;
      }
    });
    return true;
  }
  function show(field, focused) {
    const scan = fields(command('scan'));
    const found = scan.ok && fields({ ...command('locate'), token: scan.token, field });
    if (!found.ok || found.kind === 'ambiguous') {
      fields(command('clear')); anchor = null;
      if (icon) icon.style.display = 'none';
      return;
    }
    anchor = field;
    stopDiscovery(); mount(); position();
    if (!connect()) return;
    if (focused && pointer?.field === field && pointer.request === request) pointer = null;
    else request++;
    requireFocus = focused;
    open = true;
    pagePort.postMessage({ type: 'open', request, token: scan.token, form: found.form, kind: found.kind });
    observed?.disconnect(); observed = new MutationObserver(() => { if (!anchor?.isConnected || !host?.isConnected) drop(); });
    observed.observe(document, { subtree: true, childList: true });
  }
  function focus(event) {
    if (!event.isTrusted || !navigator.userActivation.isActive || document.visibilityState !== 'visible') return;
    const field = event.composedPath()[0];
    if (!(field instanceof HTMLInputElement)) return;
    if (anchor === field && open) return;
    close(); show(field, true);
  }
  function pointerDown(event) {
    if (!event.isTrusted) return;
    const path = event.composedPath();
    if (path.includes(host)) return;
    const field = path[0];
    // A click on an autofocused field does not produce another focusin.
    if (!open && event.isPrimary && event.button === 0 && field instanceof HTMLInputElement && field.matches(':focus')) {
      focus(event); return;
    }
    if (field !== anchor) close();
    if (open || !picker?.inert || !pagePort || !event.isPrimary || event.button !== 0 ||
        document.visibilityState !== 'visible' || location.href !== topURL ||
        !(field instanceof HTMLInputElement) || field.matches(':focus') ||
        field.disabled || field.readOnly || field.autocomplete === 'new-password' ||
        !(['text', 'email', 'tel', 'password'].includes(field.type) || field.autocomplete === 'one-time-code')) return;
    // Only a focus on this exact node in the same input task can join.
    // No field token, form scan, or native request on pointerdown.
    const attempt = pointer = { field, request: ++request };
    pagePort.postMessage({ type: 'prepare', request });
    setTimeout(() => {
      if (pointer !== attempt) return;
      pointer = null;
      pagePort?.postMessage({ type: 'abandon', request: attempt.request });
    }, 0);
  }
  function key(event) {
    if (!event.isTrusted || event.isComposing || !open) return;
    if (event.key === 'Escape') { event.preventDefault(); close(); }
    if (['ArrowDown', 'ArrowUp', 'Enter'].includes(event.key) && event.composedPath()[0] === anchor) {
      event.preventDefault(); pagePort?.postMessage({ type: 'key', request, key: event.key });
    }
  }
  function hidden() {
    if (document.visibilityState === 'visible') { detect(); return; }
    // Release the worker's bounded document slot until reactivation.
    navigated();
    pagePort?.disconnect(); pagePort = null;
  }
  function navigated() { stopDiscovery(); drop(); host?.remove(); host = null; anchor = null; }
  function destroy() {
    navigated(); pagePort?.disconnect(); pagePort = null;
    document.removeEventListener('focusin', focus, true); document.removeEventListener('pointerdown', pointerDown, true);
    document.removeEventListener('keydown', key, true); document.removeEventListener('visibilitychange', hidden);
    window.removeEventListener('scroll', schedule, true); window.removeEventListener('resize', schedule);
    window.removeEventListener('pagehide', destroy); window.removeEventListener('popstate', navigated); window.removeEventListener('hashchange', navigated);
    if (raf) cancelAnimationFrame(raf); delete globalThis[installed];
  }
  document.addEventListener('focusin', focus, true); document.addEventListener('pointerdown', pointerDown, true); document.addEventListener('keydown', key, true);
  document.addEventListener('visibilitychange', hidden); window.addEventListener('scroll', schedule, true); window.addEventListener('resize', schedule);
  window.addEventListener('pagehide', destroy); window.addEventListener('popstate', navigated); window.addEventListener('hashchange', navigated);
  globalThis[installed] = destroy;
  destroy.url = topURL; destroy.hostId = hostId; destroy.valid = () => Boolean(chrome.runtime.id);
  detect();
}
