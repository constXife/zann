document.addEventListener('click', (e) => {
  const target = e.target.closest('[data-do]');
  if (target) {
    if (target.tagName === 'A' && (e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    act(target.dataset.do, target);
  } else if (demo.panel && !e.target.closest('.popup,.gen,.history,article,input,select,label')) {
    demo.panel = '';
    updateStage();
  }
});
document.addEventListener('input', (e) => {
  const el = e.target,
    key = el.dataset.input;
  if (!key || key === 'days') return;
  if (key === 'state') return act('state:' + el.value);
  const value = el.type === 'checkbox' ? el.checked : el.value;
  if (key === 'query') {
    const pos = el.selectionStart,
      slot = el.closest('.frame').dataset.slot;
    demo.q = value;
    demo.selected = null;
    refilter();
    const next = $(`[data-slot="${slot}"] [data-input=query]`);
    next.focus({ preventScroll: true });
    next.setSelectionRange(pos, pos);
    return;
  }
  if (key === 'length' || key === 'symbols') {
    demo[key] = key === 'length' ? Number(value) : value;
    document.querySelectorAll('.gen').forEach((g) => {
      g.querySelector('code').textContent = example();
      g.querySelector('output').textContent = demo.length;
    });
  } else {
    demo.draft[key] = value;
    demo.dirty = true;
    document.querySelectorAll('[data-input=name]').forEach((n) => n.setCustomValidity(''));
  }
  document.querySelectorAll(`[data-input="${key}"]`).forEach((n) => {
    if (n !== el) n[el.type === 'checkbox' ? 'checked' : 'value'] = value;
  });
});
document.addEventListener('keydown', (e) => {
  if (dialog.open || opt.state !== 'filled' || e.isComposing) return;
  if (e.altKey && inVault() && current()?.kind === 'login') {
    const key = { Digit1: 'user', Digit2: 'password', Digit3: 'otp' }[e.code];
    const field = key && document.querySelector('[data-do="copy:' + key + '"]');
    if (field && field.getClientRects().length) {
      e.preventDefault();
      act('copy:' + key);
    }
    return;
  }
  if (e.ctrlKey || e.metaKey) {
    const command = { KeyN: 'new', KeyE: 'edit', KeyF: 'focus', KeyS: 'save' }[e.code];
    if (!command || !(command === 'save' ? page === 'editor' : inVault())) return;
    e.preventDefault();
    if (command === 'focus') {
      demo.mobile = 'list';
      demo.panel = '';
      updateStage();
      return focusInput('query');
    }
    if (command === 'edit' && (!current() || current().kind !== 'login')) return;
    return act(command);
  }
  if (e.key === 'Escape') {
    e.preventDefault();
    if (demo.panel || demo.reveal) {
      clearFields();
      return updateStage();
    }
    if (page === 'editor') return act('cancel');
    if (inVault()) {
      if (demo.mobile === 'detail' && $('.mobile-only')?.getClientRects().length) return act('back');
      act('clear');
      focusInput('query');
    }
  }
  if (!inVault() || e.target.dataset.input !== 'query') return;
  const rows = subset(matching());
  if (!rows.length) return;
  if (e.key === 'Enter' && rows[demo.cursor]) {
    e.preventDefault();
    return select(rows[demo.cursor].id);
  }
  if (!['ArrowUp', 'ArrowDown'].includes(e.key)) return;
  e.preventDefault();
  demo.cursor = (demo.cursor + (e.key === 'ArrowUp' ? -1 : 1) + rows.length) % rows.length;
  if (current()) {
    clearFields();
    demo.selected = null;
    updateStage();
  }
  document.querySelectorAll('.results').forEach((list) => {
    list.querySelector('.cursor')?.classList.remove('cursor');
    const item = list.children[demo.cursor];
    item.classList.add('cursor');
    item.scrollIntoView({ block: 'nearest' });
  });
});
window.addEventListener('blur', () => {
  hideValue();
});
function hideValue() {
  if (!demo.reveal) return;
  const key = demo.reveal;
  demo.reveal = '';
  document.querySelectorAll('[data-do="reveal:' + key + '"]').forEach((el) => {
    el.closest('.field').querySelector('.value').textContent = '••••••••••••';
    el.title = 'Показать';
    el.setAttribute('aria-label', el.title);
    el.innerHTML = icon('eye');
  });
}
