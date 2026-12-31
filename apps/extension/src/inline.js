import { keyIcon } from './key-icon.js';
import init, { NativeLoginList } from './wasm/zann_browser.js';
import { VirtualLoginList } from './login-list.js';
await init();
const $ = id => document.getElementById(id);
$('brand').prepend(keyIcon(document));
let progress, port, opening, busy = true, host, reportedHeight;
const loginList = new VirtualLoginList({
  root: $('items'), search: $('login-search'), input: $('login-filter'), count: $('login-count'), empty: $('login-empty'), maxHeight: 192,
  messages: { empty: 'Для этого сайта нет сохранённых логинов.', noResults: 'Нет логинов по этому запросу.', count: (found, total) => found === total ? `Логинов: ${total}` : `${found} из ${total}` },
  onError: error => { $('status').textContent = error.message; reportSize(); }
});
function send(message) { if (opening) port?.postMessage({ ...message, opening }); }
function reportSize() {
  // The reset, context and loading messages can all precede the first frame.
  // Retain the viewport until there is a usable list, prompt or error.
  if (!opening || busy || document.body.inert) return;
  const height = Math.max(48, Math.min(320, Math.ceil(document.body.getBoundingClientRect().height)));
  if (height === reportedHeight) return;
  reportedHeight = height;
  send({ type: 'size', height });
}
function buttons(disabled) {
  busy = disabled; loginList.setDisabled(disabled);
  $('login-filter').disabled = disabled;
  for (const id of ['retry', 'generate', 'use-generated']) $(id).disabled = disabled;
}
function clear() {
  clearTimeout(progress);
  $('loading').hidden = true;
  document.body.classList.remove('retain-list');
  loginList.clear();
  for (const id of ['retry', 'generate', 'use-generated']) $(id).hidden = true;
}
function revealList() {
  document.body.classList.add('retain-list');
  document.body.inert = false;
  buttons(false);
}
function reset() {
  opening = null; host = null; reportedHeight = undefined;
  document.activeElement?.blur();
  clear(); buttons(true);
  $('header').hidden = true; $('mode').hidden = true; $('status').textContent = '';
  document.body.inert = false; document.body.hidden = true;
}
function fill(item) { if (busy) return; buttons(true); send({ type: 'fill', item_id: item.item_id }); }
function key(value) {
  if (value === 'Escape') { send({ type: 'close' }); return; }
  if (!busy) loginList.key(value);
}
function receive(message) {
  if (message.type === 'identify') {
    const reuse = opening && message.preparation === opening && document.body.inert;
    if (!reuse) {
      reset();
      if (message.preparation && message.preparation !== 'stage') return;
    }
    opening = message.opening;
    document.body.hidden = false;
    document.body.inert = Boolean(reuse || message.preparation === 'stage');
    send({ type: 'ancestry', origins: Array.from(location.ancestorOrigins) });
    return;
  }
  if (!opening || message.opening !== opening) return;
  if (message.type === 'reset') { reset(); return; }
  if (message.type === 'park') {
    document.body.inert = true;
    document.activeElement?.blur();
    buttons(true);
    $('header').hidden = true; $('mode').hidden = true; $('status').textContent = '';
    loginList.park();
    return;
  }
  if (message.type === 'reorder' && document.body.inert) {
    loginList.reorder(message.positions);
    return;
  }
  if (message.type === 'key') { key(message.key); return; }
  if (message.type === 'context') {
    host = message.host;
    const label = { username: 'Только логин', otp: 'Код 2FA' }[message.kind];
    $('header').hidden = !label; $('mode').hidden = !label; $('mode').textContent = label ?? '';
  }
  if (message.type === 'new-password') { clear(); $('status').textContent = 'Надёжный пароль для нового аккаунта'; $('generate').hidden = false; buttons(false); }
  if (message.type === 'loading') {
    clear(); $('status').textContent = ''; buttons(true);
    progress = setTimeout(() => { $('loading').hidden = false; }, 150);
  }
  if (message.type === 'append') { loginList.append(message.items); return; }
  if (message.type === 'icons') { loginList.addIcons(message.icons); return; }
  if (message.type === 'activate') {
    revealList();
    loginList.activate();
  }
  if (message.type === 'stage' || message.type === 'matches') {
    if (message.type === 'stage') host = message.host;
    clear(); $('status').textContent = '';
    loginList.setModel(new NativeLoginList(JSON.stringify(message.items)), fill, host, message.total);
    if (message.type === 'stage') {
      loginList.addIcons(message.icons);
      buttons(true);
      send({ type: 'staged', height: Math.ceil(document.body.getBoundingClientRect().height) });
    } else revealList();
  }
  if (message.type === 'error') { clear(); $('status').textContent = message.code === 'locked' ? 'Разблокируйте хранилище в приложении Zann.' : message.message; $('retry').hidden = false; buttons(false); }
  if (message.type === 'generated') { clear(); $('status').textContent = `Новый надёжный пароль · ${message.length} символа. Сохраните логин отдельно после заполнения.`; $('use-generated').hidden = false; buttons(false); }
  reportSize();
}
for (const [id, type] of [['retry', 'retry'], ['generate', 'generate'], ['use-generated', 'use-generated']]) $(id).addEventListener('click', event => {
  if (!event.isTrusted || busy) return;
  buttons(true); send({ type });
});
document.addEventListener('keydown', event => {
  if (event.isComposing || !event.isTrusted || event.defaultPrevented || !['ArrowDown', 'ArrowUp', 'Escape', 'Enter', 'Home', 'End', 'PageUp', 'PageDown'].includes(event.key)) return;
  if (event.target instanceof HTMLInputElement && ['Home', 'End'].includes(event.key)) return;
  // Native button Enter already produces the correct trusted click.
  if (event.key === 'Enter' && event.target instanceof HTMLButtonElement) return;
  event.preventDefault(); key(event.key);
});
if (window.top === window || !/^[0-9a-f-]{36}$/.test(location.hash.slice(1))) {
  document.body.hidden = false; clear(); $('status').textContent = 'Откройте подсказки из поля входа на разрешённом сайте.'; buttons(true);
} else {
  reset();
  port = chrome.runtime.connect({ name: `zann-picker:${location.hash.slice(1)}` });
  port.onMessage.addListener(receive);
  port.onDisconnect.addListener(() => { port = null; reset(); });
}
window.addEventListener('pagehide', () => { port?.disconnect(); port = null; reset(); });
new ResizeObserver(reportSize).observe(document.body);
