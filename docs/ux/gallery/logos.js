// The Zann mark and comparison studies share a 100-unit square and the preview's color roles.
const logos = {
  violin: ['Скважина', 'Вырез в корпусе скрипки образует замочную скважину.'],
  bow: ['Смычок', 'Диагональ буквы Z соединяет две пары натянутых струн.'],
  shield: ['Резонанс', 'Внутри щита четыре струны огибают талию скрипки.'],
  contour: ['Контур', 'Четыре ленты складываются в защитный свод.'],
  window: ['Окно', 'Скрипка на фоне ночного окна из рассказа об Эрихе Цанне.'],
  evolution: ['Наследие', 'Щит, скрипка и замок в упрощённом силуэте.'],
  original: ['Оригинал', 'Иконка в текущих сборках клиентов.'],
};
const silhouette =
  'M46 30C34 27 25 35 27 46C39 47 38 60 27 58C15 72 23 95 50 95C77 95 85 72 73 58C62 60 61 47 73 46C75 35 66 27 54 30L54 12H46Z';
const keyhole = 'M46 66a8 8 0 1 1 8 0l4 17H42Z';
const crest = 'M50 4Q69 17 91 20V42Q91 77 50 97Q9 77 9 42V20Q31 17 50 4Z';
const scrollHead =
  '<path d="M44 5Q50 1 56 5L54 19H46Z"/><path d="M41 11h18" stroke="currentColor" stroke-width="4" stroke-linecap="round"/>';
const designs = {
  violin: `<g transform="rotate(32 50 54)">
    <path fill-rule="evenodd" d="${silhouette} ${keyhole}"/>
    <g class="foil">${scrollHead}</g></g>`,
  bow: `<path d="M21 15H83L74 23H13ZM12 29H65L56 37H4ZM44 63H96L88 71H35ZM26 77H87L79 85H17Z"/>
    <path class="foil" d="M95 7L88 21 14 91 6 92 11 82Z"/>
    <path class="foil" d="M20 76L15 71 30 57 35 62Z"/>`,
  shield: `<path fill-rule="evenodd" d="${crest} M50 14Q65 24 82 27V42Q82 70 50 87Q18 70 18 42V27Q35 24 50 14Z"/>
    <g fill="none" stroke="currentColor" stroke-width="6" stroke-linecap="round">
      <path d="M31 33C27 42 40 47 31 59M69 33C73 42 60 47 69 59"/>
      <path class="foil" d="M44 27V72M56 27V72"/>
    </g>`,
  contour: `<g fill="none" stroke="currentColor" stroke-width="8" stroke-linecap="round">
    <path d="M11 57V40Q11 25 50 8Q89 25 89 40V48C89 63 75 79 50 92"/>
    <path d="M25 66V43Q25 35 50 23Q75 35 75 43C75 56 70 65 41 82"/>
    <path d="M38 48V44L50 37L62 44C62 55 47 66 32 74"/>
    <path class="foil" stroke-width="6" d="M49 50L36 60"/>
    </g>`,
  window: `<path fill-rule="evenodd" d="M12 92V48Q12 20 50 3Q88 20 88 48V92ZM19 85H81V48Q81 26 50 11Q19 26 19 48Z"/>
    <path d="M9 88H91V95H9Z"/>
    <g transform="translate(18 24) scale(.67) rotate(24 50 54)"><path d="${silhouette}"/>${scrollHead}</g>
    <path class="foil" d="M43 23A10 10 0 1 0 46 40A10 10 0 0 1 43 23ZM73 45L74.5 50L79 52L74.5 54L73 59L71.5 54L67 52L71.5 50Z"/>`,
  evolution: `<path d="${crest}" opacity=".22"/>
    <path d="M15 57Q12 48 12 23Q32 19 50 8L65 16M87 38Q87 74 50 93L37 85" fill="none" stroke="currentColor" stroke-width="7" stroke-linejoin="round" stroke-linecap="round"/>
    <g class="foil" transform="rotate(40 50 54)"><path d="${silhouette}"/>${scrollHead}</g>
    <g fill="var(--base)"><path d="M39 53V47a11 11 0 0 1 22 0V53H55V47a5 5 0 0 0-10 0V53Z"/>
    <rect x="35" y="51" width="30" height="23" rx="7"/></g>
    <circle cx="50" cy="61" r="4"/><path d="M48 61h4l1 8h-6Z"/>`,
};
function symbol(key) {
  if (key === 'original') return '<img class="logo original" src="../../../assets/icons/icon.png" alt="">';
  return `<svg aria-hidden="true" class="logo" viewBox="0 0 100 100" fill="currentColor">${designs[key]}</svg>`;
}
