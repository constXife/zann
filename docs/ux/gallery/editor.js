function generator() {
  return `<article class="gen stack">
    <div class="row"><b>Пример пароля</b>${tool('refresh', 'Другой пример', 'reset')}</div>
    <code>${esc(example())}</code>
    <label>Длина · <output>${demo.length}</output>
      <input type="range" data-input="length" min="12" max="32" value="${demo.length}"></label>
    <label class="row"><input type="checkbox" data-input="symbols" ${demo.symbols ? 'checked' : ''}> Специальные символы</label>
    <small>Заранее подготовленный пример. Не используйте его как пароль.</small>
    ${btn('use', 'Использовать в макете', 'check', 'primary')}</article>`;
}
function input(key, title, placeholder) {
  return `<label>${title}<input type="text" autocomplete="off" maxlength="80" data-input="${key}"
    placeholder="${placeholder}" value="${esc(demo.draft[key] || '')}"></label>`;
}
function editor() {
  const d = demo.draft;
  return `<section class="editpage">
    <header class="row">${icon('key')}<h3>${d.id == null ? 'Создать логин' : 'Изменить логин'}</h3></header>
    <div class="formscroll"><div class="stack">
      ${input('name', 'Название', 'Например, Atlas')}
      ${input('site', 'Сайт', 'atlas.example')}
      ${input('user', 'Имя пользователя', 'alex@example.org')}
      <div class="row password"><div>${d.password ? field('draft', 'Пароль', d.password, true) : '<div class="unfilled"><small>Пароль</small>Откройте генератор</div>'}</div>
        ${btn('panel:gen', 'Генератор', 'dice', 'secondary')}</div>
      ${demo.panel === 'gen' ? generator() : ''}
      ${btn('extra', 'Дополнительно', demo.extra ? 'down' : 'right', 'disclosure')}
      ${
        demo.extra
          ? `<label>Папка<select data-input="folder"><option>Личное</option><option ${d.folder === 'Работа' ? 'selected' : ''}>Работа</option></select></label>
        ${input('note', 'Заметка', 'Только вымышленные данные')}
        <label class="row"><input type="checkbox" data-input="otp" ${d.otp ? 'checked' : ''}>Показать пример кода 2FA</label>
        <small>Автозаполнение только на указанном сайте</small>`
          : ''
      }
    </div></div>
    <footer class="row">${btn('cancel', 'Отмена')}${btn('save', 'Сохранить', 'check', 'primary')}</footer>
  </section>`;
}
function beginEdit(r) {
  demo.editReturn = { page: inVault() ? page : 'vault', selected: demo.selected, mobile: demo.mobile };
  demo.draft = r
    ? { ...r, password: r.password || samples[r.sample].slice(0, 20), otp: r.otp }
    : {
        name: '',
        user: '',
        site: '',
        folder: demo.category === 'work' ? 'Работа' : 'Личное',
        kind: 'login',
        logo: 'key',
        sample: 0,
      };
  page = 'editor';
  clearFields();
  demo.dirty = demo.extra = false;
  render('name');
}
function finishEdit(saved) {
  const prev = demo.editReturn;
  page = prev?.page || 'vault';
  demo.dirty = false;
  demo.draft = null;
  clearFields();
  const visible = saved && subset(matching()).includes(saved);
  demo.selected = visible ? saved.id : saved ? null : (prev?.selected ?? 0);
  demo.mobile = visible ? 'detail' : saved ? 'list' : prev?.mobile || 'list';
  demo.editReturn = null;
  render();
  if (visible)
    document.querySelectorAll('.results .selected').forEach((el) => el.scrollIntoView({ block: 'nearest' }));
  if (saved)
    notify(visible ? 'Сохранено на устройстве' : 'Сохранено вне текущей выборки', visible ? '' : 'showSaved');
}
function save() {
  const d = demo.draft;
  d.name = d.name.trim() || d.site.trim();
  if (!d.name) {
    const field = $('[data-input=name]');
    field.setCustomValidity('Укажите название или сайт');
    field.reportValidity();
    return;
  }
  if (!d.password) {
    demo.panel = 'gen';
    render();
    $('.gen').scrollIntoView({ block: 'nearest' });
    notify('Выберите демонстрационный пароль');
    return;
  }
  d.id ??= records.length;
  d.days = 0;
  d.updated = true;
  records[d.id] = d;
  demo.lastSaved = d.id;
  demo.pending = true;
  finishEdit(d);
}
