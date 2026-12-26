const groups = [
  [
    'Зашифрованная копия',
    'Для переноса хранилища на другое устройство.',
    'Создать копию',
    'Защитить копию парольной фразой?',
  ],
  [
    'Импорт',
    'Добавьте записи из файла в личное хранилище.',
    'Выбрать файл…',
    'В примере найдено 6 записей. Добавить в «Личное»?',
  ],
  [
    'Экспорт без шифрования',
    'Любой, кто получит файл, сможет прочитать пароли.',
    'Экспорт…',
    'В открытом файле будут видны все пароли. Продолжить?',
  ],
  [
    'Восстановление устройства',
    'Локальный снимок от 14 декабря · 12:40',
    'Восстановить…',
    'Изменения после 14 декабря могут быть потеряны. Восстановить снимок?',
  ],
];
function backups() {
  return `<div class="stack"><h2>Копии и данные</h2>${groups
    .map(
      ([title, desc, label, confirm], i) =>
        `<article><h3>${title}</h3><p>${desc}</p>
    ${
      demo.backup === String(i)
        ? `<b>${confirm}</b><div class="row actions">${btn('backup:', 'Отмена')}
      ${btn('backupDone', i === 2 ? 'Экспортировать без шифрования' : 'Подтвердить', '', i > 1 ? 'danger' : 'primary')}</div>`
        : btn('backup:' + i, label, '', i === 0 ? 'primary' : 'secondary')
    }</article>`,
    )
    .join('')}</div>`;
}
function extension(style) {
  return `<article class="extension stack">
    <div class="row">${symbol(style.logo)}<b>Zann</b>${tool('go:unlock', 'Заблокировать', 'lock')}</div>
    <hr><small>Автозаполнение на сайте</small><h2>atlas.example</h2>
    ${
      demo.filled
        ? `<b>Выбран аккаунт</b><p>${esc(demo.filled)}</p>${btn('fill:', 'Сменить аккаунт', 'back')}`
        : records
            .filter((r) => r.site === 'atlas.example')
            .map((r) =>
              btn(
                'fill:' + r.id,
                `${mark(r.logo)}<span>${esc(r.user)}<small>${esc(r.folder)}</small></span>${icon('right')}`,
                '',
                'item',
              ),
            )
            .join('')
    }
    <hr>${btn('go:vault', 'Открыть хранилище', 'vault')}</article>`;
}
function brand(style) {
  return `<div class="stack specimen">
    <div class="row strings signature">${symbol(style.logo)}<div><h2>Zann</h2><p>${logos[style.logo][0]} · ${palettes[style.palette]}</p></div></div>
    <p>Четыре тонкие линии повторяют струны скрипки. Они остаются на обложке и карте, вдали от полей с секретами.</p>
    <h3>Палитра</h3>
    <div class="swatches">${['accent', 'gold', 'ink', 'sub', 'base', 'panel', 'surface', 'danger']
      .map(
        (token, i) =>
          `<div><span class="swatch ${token}"></span>${['Выбор', 'Избранное', 'Текст', 'Подпись', 'Основа', 'Панель', 'Поля', 'Ошибка'][i]}<small data-token="${token}"></small></div>`,
      )
      .join('')}</div>
    <h3>Иерархия текста</h3>
    ${itemRow(records[0], 0)}${otp()}
    <p>Системный шрифт для названий и подписей. Табличные цифры сохраняют ширину кода при обновлении.</p>
    <a href="../brand.md">Открыть брендбук ↗</a></div>`;
}
function components() {
  return `<div class="stack"><h3>Действия</h3><div class="row actions">
    ${btn('new', 'Создать', 'plus', 'primary')}${btn('go:generator', 'Генератор', 'dice', 'secondary')}
    <button disabled>Сохранить</button></div><h3>Поля записи</h3>
    <div class="fields">${field('user', 'Имя пользователя', records[0].user)}${field('password', 'Пароль', samples[0], true)}</div>
    ${otp()}<h3>Синхронизация</h3>
    ${['Сохранено на устройстве', 'Синхронизировано', 'Нет соединения']
      .map((s, i) => `<div class="row tone${i}">${icon(['time', 'cloud', 'alert'][i])} ${s}</div>`)
      .join('')}</div>`;
}
function unlock(style) {
  return `<div class="stack unlock">${symbol(style.logo)}<h2>Разблокировать Zann</h2>
    <p>Используйте пароль разблокировки этого устройства.</p>
    <div class="row dummy">${icon('lock')}••••••••••••</div>
    ${btn('go:vault', 'Разблокировать', '', 'primary')}
    <small>Демонстрационный вход. Вводить пароль не нужно.</small></div>`;
}
function stateView() {
  const blank = {
    unlock: ['lock', 'Первый вход', 'Подключите аккаунт на этом устройстве.', 'К примеру входа'],
    backups: [
      'archive',
      'Нет локальных снимков',
      'Создайте защищённую копию для переноса данных.',
      'Посмотреть варианты',
    ],
    extension: [
      'browser',
      'Для atlas.example нет логинов',
      'Проверьте сайт или выберите другой аккаунт.',
      'Показать пример',
    ],
    editor: [
      'edit',
      'Новая запись',
      'Заполните название и выберите демонстрационный пароль.',
      'Открыть форму',
    ],
    generator: [
      'dice',
      'Пароль ещё не выбран',
      'Посмотрите один из подготовленных примеров.',
      'Показать пример',
    ],
  };
  const [glyph, title, body, action] = {
    loading: ['reset', 'Загрузка…', 'Получаем данные для просмотра.', 'Завершить загрузку'],
    error:
      page === 'unlock'
        ? [
            'lock',
            'Не удалось разблокировать Zann',
            'Проверьте пароль этого устройства и раскладку.',
            'Повторить',
          ]
        : ['alert', 'Не удалось загрузить данные', 'Проверьте соединение и повторите попытку.', 'Повторить'],
    empty: blank[page] || [
      'vault',
      'Хранилище пусто',
      'Добавьте первую запись, чтобы найти её на этом устройстве.',
      'Создать логин',
    ],
  }[opt.state];
  return `<div class="empty"><div class="state ${opt.state}">${icon(glyph)}<h2>${title}</h2><p>${body}</p>
    ${btn('resume', action, '', 'primary')}</div></div>`;
}
function screen(style) {
  if (opt.state !== 'filled') return stateView();
  if (['vault', 'card', 'search'].includes(page)) return workspace();
  if (page === 'editor') return editor();
  const view = { backups, extension, brand, components, unlock, generator };
  return `<div class="standalone ${page}">${view[page](style)}</div>`;
}
