function navigation(all) {
  function links(keys) {
    return keys
      .map((k) => {
        const [glyph, title] = categories[k],
          n = subset(all, k).length;
        return btn(
          'cat:' + k,
          `<span>${title}</span><small>${n}</small>`,
          glyph,
          k === demo.category ? 'chosen' : '',
        );
      })
      .join('');
  }
  return `<aside>
    <div class="identity row">${mark('vault')}<div><strong>Личное</strong><small>alex@example.org</small></div></div>
    <div class="navitems">
      ${links(['all', 'star', 'recent'])}
      <h4>Категории</h4>${links(['login', 'card', 'note', 'api'])}
      <h4>Папки</h4>${links(['work', 'home'])}
      <hr>${links(['trash'])}
    </div>
    <div class="sync">${btn('panel:sync', demo.pending ? 'На устройстве' : 'Синхронизировано', demo.pending ? 'time' : 'cloud')}
    ${demo.panel === 'sync' || demo.panel === 'navSync' ? `<div class="popup"><b>demo.example</b><p>${demo.pending ? 'Изменения ещё не отправлены.' : 'Последняя синхронизация в 12:40'}</p>${btn('sync', 'Синхронизировать', '', 'primary')}</div>` : ''}</div>
  </aside>`;
}
function filterMenu() {
  return `<div class="popup dates"><b>Дата изменения</b>${Object.entries(ranges)
    .map(([k, title]) => btn('range:' + k, title, Number(k) === demo.range ? 'check' : 'time'))
    .join('')}
    <label>Число дней, включая сегодня<input required type="number" data-input="days" min="1" max="365" value="${demo.range || 14}"></label>
    ${btn('period', 'Применить', '', 'primary')}</div>`;
}
function highlight(name) {
  const query = demo.q.trim().toLowerCase();
  const i = name.toLowerCase().indexOf(query);
  if (!query || i < 0) return esc(name);
  return (
    esc(name.slice(0, i)) +
    '<mark>' +
    esc(name.slice(i, i + query.length)) +
    '</mark>' +
    esc(name.slice(i + query.length))
  );
}
function itemRow(r, i) {
  return `<button class="item ${r.id === demo.selected ? 'selected' : ''} ${i === demo.cursor ? 'cursor' : ''}" data-do="select:${r.id}">
    ${mark(r.logo)}<span><strong>${highlight(r.name)}</strong>
    <small class="subtitle" title="${esc(r.user + ' · ' + r.folder)}"><span>${esc(r.user)}</span><span>${esc(r.folder)}</span></small></span>
    ${r.star ? icon('star') : ''}</button>`;
}
function emptyList(all) {
  const outside = all.length && demo.category !== 'all';
  const filtered = demo.q || demo.range;
  return `<div class="empty">${icon(filtered ? 'search' : 'folder')}<b>${filtered ? 'В разделе нет совпадений' : 'Здесь пока пусто'}</b>
    ${outside ? btn('cat:all', `Все записи (${all.length})`, 'layers', 'secondary') : ''}
    ${filtered ? btn('clear', 'Сбросить фильтры', '', 'secondary') : ''}</div>`;
}
function listPanel(all, rows) {
  return `<section class="list">
    <div class="row searchbar">
      ${tool('panel:nav', 'Разделы', 'menu', 'narrow')}
      <label class="search">${icon('search')}<input type="search" aria-label="Поиск записей" autocomplete="off"
        placeholder="Поиск" value="${esc(demo.q)}" data-input="query"></label>
      ${tool('panel:dates', 'Дата изменения', 'filter', demo.range ? 'chosen' : '')}
      ${demo.panel === 'dates' ? filterMenu() : ''}
    </div>
    ${demo.range ? btn('range:0', ranges[demo.range] || `За ${demo.range} дн.`, 'close', 'chip') : ''}
    <div class="row grouphead"><h3>${categories[demo.category][1]}</h3>
    ${demo.category !== 'trash' ? tool('new', 'Создать логин (Ctrl+N)', 'plus', 'primary') : ''}</div>
    <div class="results">${rows.length ? rows.map(itemRow).join('') : emptyList(all)}</div>
  </section>`;
}
function field(key, label, value, masked = false) {
  const show = demo.reveal === key,
    ok = demo.copied === key;
  return `<div class="field">
    <button data-do="copy:${key}" title="Копировать · ${label}" aria-label="Копировать · ${label}">
      <span><small>${label}</small><span class="value ${masked ? 'mono' : ''}">${masked && !show ? '••••••••••••' : esc(value)}</span></span>
      ${icon(ok ? 'check' : 'copy')}</button>
      ${masked ? tool('reveal:' + key, show ? 'Скрыть' : 'Показать', show ? 'hide' : 'eye') : ''}
    </div>`;
}
function otp() {
  return `<button class="otp" data-do="copy:otp" aria-label="Копировать одноразовый код">
    <svg viewBox="0 0 40 40" class="timer" aria-hidden="true"><circle cx="20" cy="20" r="17"/>
    <circle pathLength="30" cx="20" cy="20" r="17" stroke-dasharray="30"/><text x="20" y="25" text-anchor="middle"></text></svg>
    <span><small>Одноразовый код</small><b class="digits"></b></span>${icon(demo.copied === 'otp' ? 'check' : 'copy')}</button>`;
}
function detailBody(r) {
  if (r.kind === 'card')
    return `<div class="bank strings"><div class="row">${mark('north')} North Bank</div>
    <strong>••••　••••　••••　4826</strong><small>ALEX DEMO　　08 / 30</small></div>
    <div class="fields">${field('number', 'Номер карты', '0000 0000 0000 4826', true)}
    ${field('expiry', 'Срок действия', '08 / 30')}${field('cvv', 'Код безопасности', '000', true)}</div>`;
  if (r.kind === 'note')
    return `<div class="fields">${field('note', 'Заметка', 'Гостевая сеть на первом этаже', true)}</div>`;
  if (r.kind === 'api') return `<div class="fields">${field('api', 'Ключ API', 'demo_only', true)}</div>`;
  return `<div class="fields">${field('user', 'Имя пользователя', r.user)}
    ${field('password', 'Пароль', r.password || samples[r.sample].slice(0, 20), true)}
    ${r.site ? field('site', 'Сайт', r.site) : ''}</div>
    ${r.otp ? otp() : ''}
    ${r.note ? `<div class="fields">${field('note', 'Заметка', r.note, true)}</div>` : ''}`;
}
function detailPanel(r) {
  if (!r)
    return `<section class="detail empty">${icon('vault')}<b>Выберите запись</b>
    <small>↑ ↓　Выбор　　 Enter　Открыть</small></section>`;
  return `<section class="detail">
    <div class="row detailbar">${tool('back', 'Вернуться к списку', 'back', 'mobile-only')}
      <span>${icon('folder')} ${esc(r.folder)}</span>
      ${tool('star', r.star ? 'Убрать из избранного' : 'В избранное', 'star', r.star ? 'gold' : '')}
      ${r.kind === 'login' ? tool('edit', 'Редактировать (Ctrl+E)', 'edit') : ''}</div>
    <div class="detailbody">
      <div class="row title">${mark(r.logo)}<div><h2>${esc(r.name)}</h2><small>${{ login: 'Логин', note: 'Заметка', api: 'Для разработки', card: 'Банковская карта' }[r.kind]}</small></div></div>
      ${detailBody(r)}
      <div class="row history"><small>${r.days ? 'Изменено ' + r.days + ' дн. назад' : 'Изменено сегодня'}</small>
      ${btn('panel:history', 'История', 'time')}</div>
      ${demo.panel === 'history' ? `<article><b>История изменений</b><p>${r.updated ? 'Только что · Изменена запись' : 'Последняя версия · Создана запись'}</p>${btn('panel:history', 'Закрыть')}</article>` : ''}
    </div></section>`;
}
function workspace() {
  const all = matching(),
    rows = subset(all);
  return `<div class="workspace ${demo.mobile}Mode ${['nav', 'navSync'].includes(demo.panel) ? 'drawer' : ''}">
    ${navigation(all)}${listPanel(all, rows)}${detailPanel(rows.find((r) => r.id === demo.selected))}
    ${['nav', 'navSync'].includes(demo.panel) ? btn('panel:nav', 'Закрыть меню', '', 'shade') : ''}</div>`;
}
