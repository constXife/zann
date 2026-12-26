let pendingAction, toastTimer, copyTimer, revealTimer;
const dialog = $('dialog');
const inVault = () => ['vault', 'card', 'search'].includes(page);
function confirmLeave(action) {
  if (!demo?.dirty) return action();
  pendingAction = action;
  dialog.showModal();
}
function route() {
  const [key, params] = location.hash.slice(1).split('?');
  const values = new URLSearchParams(params);
  opt = { ...defaults };
  for (const k of Object.keys(options)) {
    const v = values.get(k);
    if (Object.hasOwn(options[k], v)) opt[k] = v;
  }
  if (opt.split === 'on') setSplit(true);
  openPage(Object.hasOwn(pages, key) ? key : 'vault', true);
}
function openPage(key, viaHash = false) {
  if (!viaHash || ['brand', 'components', 'studio'].includes(key)) opt.state = 'filled';
  const { pending, recent } = demo || {};
  demo = initial(key);
  if (recent) Object.assign(demo, { pending, recent });
  page = key;
  demo.cursor = subset(matching()).indexOf(current());
  if (key === 'editor') return beginEdit();
  render(key === 'search' ? 'query' : '');
}
function address(key) {
  const values = new URLSearchParams();
  for (const k in defaults) if (opt[k] !== defaults[k]) values.set(k, opt[k]);
  return '#' + key + (values.size ? '?' + values : '');
}
function choice(k, icons) {
  return `<div class="seg">${Object.entries(options[k])
    .map(
      ([v, label], i) =>
        `<button data-do="${k}:${v}" title="${label}" aria-label="${label}" aria-pressed="${opt[k] === v}">
    ${icons ? icons[i] : icon(v)}${k === 'device' ? `<span>${label}</span>` : ''}</button>`,
    )
    .join('')}</div>`;
}
function header() {
  const links = Object.entries(pages).map(
    ([k, [glyph, title]], i) =>
      (i === 8 ? '<h4>Дизайн-система</h4>' : '') +
      `<a href="${address(k)}" data-do="go:${k}" ${page === k ? 'aria-current="page"' : ''}>${icon(glyph)}${title}</a>`,
  );
  $('nav').innerHTML =
    `<h4>Экраны</h4>${links.join('')}<a class="book" href="../brand.md" target="_blank" rel="noopener">${icon('book')}Брендбук ↗</a>`;
  $('#controls').innerHTML =
    `<label class="statecontrol">Состояние<select ${['components', 'brand', 'studio'].includes(page) ? 'disabled' : ''} data-input="state" aria-label="Состояние">
    ${Object.entries(options.state)
      .map(([k, name]) => `<option value="${k}" ${opt.state === k ? 'selected' : ''}>${name}</option>`)
      .join('')}</select></label>
    ${choice('theme', [icon('moon'), icon('sun')])}${choice('density', [icon('expand'), icon('compact')])}${choice('size', ['A', 'A+'])}
    ${tool('reset', 'Сбросить демо', 'reset')}`;
  const lab = page === 'studio';
  $('#mast-logo').innerHTML = symbol(opt.logo);
  $('#styles').innerHTML = lab ? '' : styleBar();
  $('#devices').innerHTML = lab
    ? btn('style:preview', 'Сравнить в хранилище', 'vault', 'primary')
    : choice('device');
  $('h1').textContent = pages[page][1];
  $('#summary').textContent = pages[page][2];
  $('main>footer').innerHTML = `<span>${icon('lock')} Макет · только вымышленные данные</span>
    ${btn('panel:help', 'Сочетания клавиш', 'code')}`;
}
function frame(device, side = 'A', slot = side) {
  const style = look(side);
  return `<div class="frame ${device}" data-palette="${style.palette}" data-slot="${slot}">
    <div class="chrome">${opt.split === 'on' ? '<b>' + side + '</b>' : '<i></i>'}<span>${symbol(style.logo)} Zann</span>
    ${page !== 'unlock' ? tool('go:unlock', 'Заблокировать', 'lock') : ''}</div>
    ${screen(style)}</div>`;
}
function focusInput(key) {
  const el = $(`[data-input="${key}"]`);
  if (el) {
    el.focus({ preventScroll: true });
    el.select?.();
  }
}
function render(focus = '') {
  hideValue();
  if (location.hash !== address(page)) history.replaceState(null, '', address(page));
  document.body.dataset.theme = opt.theme;
  document.body.dataset.palette = page === 'studio' || opt.split === 'on' ? brandStyle.palette : opt.palette;
  document.body.classList.toggle('in-studio', page === 'studio');
  const stage = $('#stage');
  stage.className = [
    opt.density,
    opt.size,
    opt.split === 'on' ? 'split' : opt.device === 'compare' ? 'pair' : '',
  ].join(' ');
  header();
  const nav = $('nav'),
    active = nav.querySelector('[aria-current]');
  if (
    nav.scrollWidth > nav.clientWidth &&
    (active.offsetLeft < nav.scrollLeft ||
      active.offsetLeft + active.offsetWidth > nav.scrollLeft + nav.clientWidth)
  )
    nav.scrollLeft = active.offsetLeft - 18;
  $('#toast').replaceChildren();
  updateStage();
  if (focus) focusInput(focus);
}
function updateStage() {
  const stage = $('#stage');
  if (page === 'studio') {
    stage.innerHTML = studio();
    return;
  }
  const scrolls = ['.results', '.detailbody', '.formscroll', '.standalone', '.navitems'];
  const prev = scrolls.map((sel) => [...stage.querySelectorAll(sel)].map((el) => el.scrollTop));
  const focused = document.activeElement;
  const previous = focused.closest('.frame');
  const ref = focused.dataset.do;
  const textField = focused.dataset.input;
  const pos = focused.selectionStart;
  stage.innerHTML =
    (opt.split === 'on'
      ? frame(opt.device, 'A') + frame(opt.device, 'B')
      : opt.device === 'compare'
        ? frame('desktop') + frame('phone', 'A', 'phone')
        : frame(opt.device)) +
    (demo.panel === 'help'
      ? `<div class="popup help"><div class="row"><b>Сочетания клавиш</b>${tool('panel:help', 'Закрыть', 'close')}</div>
      <p>Ctrl F　Поиск<br>↑ ↓　Выбор записи<br>Enter　Открыть<br>Alt 1 / 2 / 3　Логин / пароль / код<br>Ctrl N　Новый логин<br>Ctrl E　Редактировать<br>Ctrl S　Сохранить<br>Esc　Закрыть или отменить</p>
      <small>Копирование в макете имитируется.</small></div>`
      : '');
  scrolls.forEach((sel, i) =>
    stage.querySelectorAll(sel).forEach((el, j) => (el.scrollTop = prev[i][j] || 0)),
  );
  stage.querySelectorAll('[data-token]').forEach((el) => {
    el.textContent = getComputedStyle(el)
      .getPropertyValue('--' + el.dataset.token)
      .trim();
  });
  if (previous && ref) {
    const frame = stage.querySelector(`[data-slot="${previous.dataset.slot}"]`);
    frame?.querySelector('[data-do="' + ref + '"]')?.focus({ preventScroll: true });
  }
  if (previous && textField) {
    const input = stage.querySelector(`[data-slot="${previous.dataset.slot}"] [data-input="${textField}"]`);
    if (input?.getClientRects().length) {
      input.focus({ preventScroll: true });
      if (pos != null) input.setSelectionRange(pos, pos);
    }
  }
  tick();
}
function notify(text, action = '') {
  clearTimeout(toastTimer);
  $('#toast').innerHTML = icon('check') + esc(text) + (action ? btn(action, 'Показать') : '');
  toastTimer = setTimeout(() => $('#toast').replaceChildren(), action ? 6500 : 2700);
}
function tick() {
  const seconds = Math.floor(Date.now() / 1000);
  document.querySelectorAll('.timer').forEach((timer) => {
    timer.querySelector('text').textContent = 30 - (seconds % 30);
    timer.querySelector('circle+circle').setAttribute('stroke-dashoffset', seconds % 30);
    timer.parentElement.querySelector('b').textContent = ['042 619', '386 105', '912 403'][
      Math.floor(seconds / 30) % 3
    ];
  });
}
window.addEventListener('hashchange', () => {
  const requested = location.hash;
  history.replaceState(null, '', address(page));
  confirmLeave(() => {
    history.replaceState(null, '', requested);
    route();
  });
});
setInterval(tick, 1000);
route();
