'use strict';
const pages = {
  vault: ['vault', 'Хранилище', 'Выберите запись, скопируйте логин или откройте историю.'],
  search: ['search', 'Поиск', 'Выберите аккаунт стрелками и нажмите Enter.'],
  card: ['card', 'Банковская карта', 'Проверьте последние цифры и откройте нужное поле.'],
  editor: ['edit', 'Новая запись', 'Попробуйте генератор, дополнительные поля и сохранение.'],
  generator: ['dice', 'Генератор', 'Настройте вид демонстрационного пароля.'],
  unlock: ['lock', 'Разблокировка', 'Откройте демонстрационное хранилище без ввода пароля.'],
  backups: ['archive', 'Копии и данные', 'Сравните зашифрованную копию и открытый экспорт.'],
  extension: ['browser', 'Расширение', 'Выберите аккаунт для вымышленного сайта.'],
  studio: ['duo', 'Знаки и палитры', 'Выберите A или B, затем нажмите на знак и палитру.'],
  components: ['grid', 'Компоненты', 'Проверьте действия, поля и статусы при разном масштабе.'],
  brand: ['layers', 'Фирменный стиль', 'Цвет, типографика и знак Zann в двух темах.'],
};
const options = {
  ...styleOptions,
  theme: { dark: 'Тёмная', light: 'Светлая' },
  density: { regular: 'Свободно', compact: 'Компактно' },
  size: { normal: 'Обычный текст', large: 'Крупный текст' },
  device: { desktop: 'Компьютер', tablet: 'Планшет', phone: 'Телефон', compare: 'Рядом' },
  state: { filled: 'С данными', empty: 'Пусто', loading: 'Загрузка', error: 'Ошибка' },
};
const defaults = {
  ...styleDefaults,
  theme: 'dark',
  density: 'regular',
  size: 'normal',
  device: 'desktop',
  state: 'filled',
};
const $ = (selector) => document.querySelector(selector);
const esc = (s) =>
  String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
const btn = (action, label, glyph = '', cls = '') =>
  `<button type="button" data-do="${action}" class="${cls}">${glyph ? icon(glyph) : ''}${label}</button>`;
const tool = (action, label, glyph, cls = '') =>
  `<button type="button" data-do="${action}" class="tool ${cls}" aria-label="${label}" title="${label}">${icon(glyph)}</button>`;
const seed = [
  ['atlas', 'Atlas', 'alex@studio.example', 'Работа', 0, true],
  ['orbit', 'Orbit', 'alex@home.example', 'Личное', 1, true],
  ['forma', 'Forma', 'design@studio.example', 'Работа', 4, false],
  ['north', 'North Bank', '•••• 4826', 'Личное', 6, true, 'card'],
  ['prism', 'Prism Cloud', 'alex@studio.example', 'Работа', 11, false],
  ['atlas', 'Atlas', 'alex@home.example', 'Личное', 18, false],
  ['mint', 'Mint', 'alex@home.example', 'Личное', 25, false],
  ['note', 'Домашняя сеть', 'Заметка', 'Личное', 42, false, 'note'],
  ['code', 'Sandbox', 'Тестовый ключ', 'Работа', 60, false, 'api'],
];
const categories = {
  all: ['layers', 'Все записи'],
  star: ['star', 'Избранное'],
  recent: ['time', 'Недавние'],
  login: ['key', 'Логины'],
  card: ['card', 'Карты'],
  note: ['note', 'Заметки'],
  api: ['code', 'Для разработки'],
  work: ['folder', 'Работа'],
  home: ['folder', 'Личное'],
  trash: ['trash', 'Корзина'],
};
const ranges = { 0: 'За всё время', 1: 'Сегодня', 7: 'Последние 7 дней', 30: 'Последние 30 дней' };
let page, opt, demo, records;
function resetData() {
  records = seed.map(([logo, name, user, folder, days, star, kind = 'login'], id) => ({
    id,
    logo,
    name,
    user,
    folder,
    days,
    star,
    kind,
    otp: logo === 'atlas',
    site: kind === 'login' ? logo + '.example' : '',
    sample: 0,
  }));
}
function initial(screen) {
  return {
    q: screen === 'search' ? 'Atlas' : '',
    category: 'all',
    range: 0,
    selected: screen === 'card' ? 3 : 0,
    cursor: 0,
    mobile: screen === 'card' ? 'detail' : 'list',
    panel: '',
    reveal: '',
    copied: '',
    recent: [0, 1, 3],
    dirty: false,
    draft: null,
    extra: false,
    pending: false,
    sample: 0,
    length: 20,
    symbols: true,
    backup: '',
    filled: '',
    editReturn: null,
  };
}
function matching() {
  const q = demo.q.toLowerCase().trim();
  return records.filter(
    (r) =>
      (!demo.range || r.days < demo.range) &&
      [r.name, r.site, r.user, r.folder].some((v) => v.toLowerCase().includes(q)),
  );
}
function subset(all, category = demo.category) {
  if (category === 'all') return all;
  if (category === 'recent') return demo.recent.map((id) => all.find((r) => r.id === id)).filter(Boolean);
  return all.filter((r) =>
    category === 'star'
      ? r.star
      : category === 'work'
        ? r.folder === 'Работа'
        : category === 'home'
          ? r.folder === 'Личное'
          : r.kind === category,
  );
}
const current = () => records[demo.selected];

const samples = [
  'demo!Atlas_48+Maple-72~River.21&',
  'demo#Orbit_91+Paper-37~Mango.15&',
  'demo+Prism_24!Cedar-83~Ocean.67&',
];
const example = () =>
  (demo.symbols ? samples[demo.sample] : samples[demo.sample].replace(/\W|_/g, 'x')).slice(0, demo.length);
function clearFields() {
  demo.reveal = demo.copied = demo.panel = '';
}
resetData();
