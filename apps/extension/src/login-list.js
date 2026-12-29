// Shared DOM/keyboard adapter over the Rust-filtered metadata view. No matching,
// text filtering, ranking, usage writes or secret requests live in this module.
import { siteIcon } from './site-icons.js';
export const LOGIN_ROW_HEIGHT = 48;
export function visibleWindow(total, scrollTop, height, rowHeight, overscan) {
  const top = Math.min(Math.max(0, scrollTop), Math.max(0, total * rowHeight - height));
  return { start: Math.max(0, Math.floor(top / rowHeight) - overscan), end: Math.min(total, Math.ceil((top + height) / rowHeight) + overscan) };
}
// The observed host also identifies the saved site for an exact or same-origin match.
export function inlineSubtitle({ username, title, match_quality }, host) {
  const primary = username || title;
  const suffix = ` (${username})`;
  const label = username && title.endsWith(suffix) ? title.slice(0, -suffix.length) : title;
  if (label && label !== primary) return label;
  return (match_quality === 'exact' || match_quality === 'origin') && host !== primary ? host : '';
}
export class VirtualLoginList {
  constructor({ root, search, input, count, empty, maxHeight, messages, onError }) {
    Object.assign(this, { root, search, input, count, empty, maxHeight, messages, onError });
    this.revision = 0; this.disabled = true; this.selected = -1; this.model = null;
    this.spacer = document.createElement('div'); this.spacer.className = 'login-space';
    this.layer = document.createElement('div'); this.layer.className = 'login-window';
    this.spacer.append(this.layer); root.replaceChildren(this.spacer);
    root.classList.add('login-list'); root.setAttribute('role', 'listbox');
    root.style.setProperty('--login-row-height', `${LOGIN_ROW_HEIGHT}px`);
    input.setAttribute('role', 'combobox'); input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-controls', root.id); input.setAttribute('aria-expanded', 'false');
    input.addEventListener('input', () => this.boundary(() => {
      if (!this.model) return;
      this.revision++; this.model.filter(input.value); this.selected = this.model.count() ? 0 : -1;
      this.render(true);
    }));
    const keyboard = event => {
      if (!event.isTrusted || event.isComposing || (event.key === 'Enter' && event.target instanceof HTMLButtonElement)) return;
      if (event.target === input && input.value && ['Home', 'End'].includes(event.key)) return;
      if (this.key(event.key)) { event.preventDefault(); event.stopPropagation(); }
    };
    input.addEventListener('keydown', keyboard); root.addEventListener('keydown', keyboard);
    root.addEventListener('scroll', () => {
      if (this.animation !== undefined) return;
      this.animation = requestAnimationFrame(() => { this.animation = undefined; this.boundary(() => this.render()); });
    });
    this.clear();
  }
  boundary(operation) {
    try { operation(); }
    catch (error) { this.clear(); this.failure = error; this.onError(error); }
  }
  clear() {
    this.revision++; this.model?.free(); this.model = null; this.selected = -1; this.disabled = true;
    if (this.animation !== undefined) cancelAnimationFrame(this.animation); this.animation = undefined;
    this.input.value = ''; this.input.disabled = true; this.input.removeAttribute('aria-activedescendant'); this.root.removeAttribute('aria-activedescendant');
    this.input.setAttribute('aria-expanded', 'false'); this.search.hidden = true; this.root.hidden = true;
    this.empty.hidden = true; this.count.textContent = ''; this.layer.replaceChildren(); this.spacer.style.height = '0px';
    this.expected = 0; this.icons = null; this.onFill = null; this.failure = null; this.inlineHost = undefined;
    this.empty.textContent = ''; this.height = 0; this.root.style.height = '';
    this.layer.style.transform = '';
  }
  setModel(model, onFill, inlineHost, total) {
    this.clear(); this.model = model; this.onFill = onFill; this.inlineHost = inlineHost; this.icons = new Map(); this.expected = total;
    this.selected = model.count() ? 0 : -1; this.input.maxLength = model.query_limit();
    this.search.hidden = total * LOGIN_ROW_HEIGHT <= this.maxHeight;
    this.root.tabIndex = this.search.hidden ? 0 : -1;
    this.input.disabled = false; this.disabled = false; this.render(true);
  }
  append(items) {
    if (!this.model) return;
    this.model.append(JSON.stringify(items));
    if (this.selected < 0 && this.model.count()) this.selected = 0;
    this.render(false, true);
  }
  addIcons(icons) {
    if (!this.model || !icons.length) return;
    for (const [host, pixels] of icons) this.icons.set(host, pixels);
    for (const button of this.layer.children) {
      const pixels = this.icons.get(button.dataset.host);
      if (!pixels || button.querySelector('canvas')) continue;
      button.querySelector('.avatar')?.remove();
      button.prepend(siteIcon(pixels));
    }
  }
  park() {
    if (this.animation !== undefined) cancelAnimationFrame(this.animation);
    this.animation = undefined;
    const changed = this.input.value || this.selected > 0 || this.root.scrollTop;
    if (this.input.value) this.model.filter('');
    this.input.value = '';
    this.selected = this.model.count() ? 0 : -1;
    if (changed) this.render(true);
    for (const target of [this.input, this.root]) target.removeAttribute('aria-activedescendant');
  }
  reorder(positions) {
    if (this.model.reorder(Uint32Array.from(positions))) {
      this.revision++;
      this.render(true);
    }
  }
  activate() {
    const selected = this.layer.querySelector('[aria-selected=true]');
    if (selected) for (const target of [this.input, this.root]) target.setAttribute('aria-activedescendant', selected.id);
  }
  setDisabled(disabled) {
    this.disabled = disabled;
    for (const row of this.layer.children) row.disabled = disabled;
  }
  fill(index) {
    if (this.disabled || !this.model || index < 0 || index >= this.model.count()) return;
    const [item] = JSON.parse(this.model.window(index, 1));
    this.onFill(item);
  }
  key(key) {
    if (this.disabled || !this.model || !this.model.count()) return false;
    const size = this.model.count(), page = Math.max(1, Math.floor(this.maxHeight / LOGIN_ROW_HEIGHT));
    switch (key) {
      case 'ArrowDown': this.selected = (this.selected + 1) % size; break;
      case 'ArrowUp': this.selected = (this.selected - 1 + size) % size; break;
      case 'Home': this.selected = 0; break;
      case 'End': this.selected = size - 1; break;
      case 'PageDown': this.selected = Math.min(size - 1, this.selected + page); break;
      case 'PageUp': this.selected = Math.max(0, this.selected - page); break;
      case 'Enter': this.fill(this.selected); return true;
      default: return false;
    }
    const top = this.selected * LOGIN_ROW_HEIGHT, bottom = top + LOGIN_ROW_HEIGHT;
    if (top < this.root.scrollTop) this.root.scrollTop = top;
    else if (bottom > this.root.scrollTop + this.height) this.root.scrollTop = bottom - this.height;
    this.render(); return true;
  }
  render(resetScroll = false, append = false) {
    if (!this.model) return;
    const total = this.model.total(), count = this.model.count();
    const pending = total < this.expected;
    this.count.textContent = this.messages.count(count, total) + (pending ? ' …' : '');
    this.empty.hidden = count !== 0; this.empty.textContent = pending ? '…' : total ? this.messages.noResults : this.messages.empty;
    this.root.hidden = count === 0; this.input.setAttribute('aria-expanded', String(count > 0));
    this.height = Math.min(count * LOGIN_ROW_HEIGHT, this.maxHeight);
    this.root.style.height = `${this.height}px`; this.spacer.style.height = `${count * LOGIN_ROW_HEIGHT}px`;
    // Chromium ignores scrollTop writes on a hidden scroll container.
    if (resetScroll) this.root.scrollTop = 0;
    const { start, end } = visibleWindow(count, this.root.scrollTop, this.height, LOGIN_ROW_HEIGHT, 2);
    // Appending outside the window must preserve the focused/clicked node.
    if (append && this.layer.children.length === end - start &&
        (!count || this.layer.firstChild?.dataset.index === String(start))) {
      for (const row of this.layer.children) row.setAttribute('aria-setsize', String(count));
      return;
    }
    const rows = JSON.parse(this.model.window(start, end - start));
    const revision = this.revision, focused = this.layer.contains(document.activeElement) ? document.activeElement.dataset.index : null;
    this.layer.style.transform = `translateY(${start * LOGIN_ROW_HEIGHT}px)`;
    this.layer.replaceChildren(...rows.map((item, offset) => {
      const index = start + offset, button = document.createElement('button');
      button.type = 'button'; button.className = 'match'; button.tabIndex = -1; button.disabled = this.disabled;
      button.id = `${this.root.id}-row-${index}`; button.dataset.index = String(index); button.setAttribute('role', 'option');
      button.setAttribute('aria-posinset', String(index + 1)); button.setAttribute('aria-setsize', String(count));
      button.setAttribute('aria-selected', String(index === this.selected));
      button.dataset.host = item.saved_host;
      const pixels = this.icons.get(item.saved_host);
      if (pixels) button.append(siteIcon(pixels));
      else if (this.inlineHost === undefined) {
        const avatar = document.createElement('span'); avatar.className = 'avatar'; avatar.setAttribute('aria-hidden', 'true');
        avatar.textContent = Array.from(item.username || item.title)[0]?.toUpperCase() ?? '';
        button.append(avatar);
      }
      const copy = document.createElement('span'); copy.className = 'copy';
      const user = document.createElement('span'); user.className = 'user'; user.textContent = item.username || item.title;
      const subtitle = this.inlineHost === undefined ? (item.username ? item.title : '') : inlineSubtitle(item, this.inlineHost);
      const name = document.createElement('span'); name.className = 'name'; name.textContent = subtitle; name.hidden = !subtitle;
      button.title = subtitle ? `${user.textContent} — ${subtitle}` : user.textContent;
      copy.append(user, name); button.append(copy);
      button.addEventListener('click', event => { if (event.isTrusted && this.revision === revision) this.fill(index); });
      return button;
    }));
    const selected = document.getElementById(`${this.root.id}-row-${this.selected}`);
    for (const target of [this.input, this.root]) {
      if (selected) target.setAttribute('aria-activedescendant', selected.id); else target.removeAttribute('aria-activedescendant');
    }
    if (focused !== null) {
      const replacement = this.layer.querySelector(`[data-index="${focused}"]`);
      (replacement ?? this.input).focus({ preventScroll: true });
    }
  }
}
