const palettes = {
  emerald: 'Emerald',
  sea: 'Deep Sea',
  nocturne: 'Nocturne',
  obsidian: 'Obsidian',
  verdigris: 'Verdigris',
};
const styleOptions = {
  logo: logos,
  palette: palettes,
  logoB: logos,
  paletteB: palettes,
  split: { off: 'Один', on: 'Два' },
};
const brandStyle = { logo: 'violin', palette: 'emerald' };
const styleDefaults = {
  ...brandStyle,
  logoB: brandStyle.logo,
  paletteB: 'nocturne',
  split: 'off',
};
let target = 'A';
function look(side) {
  return side === 'A' ? { logo: opt.logo, palette: opt.palette } : { logo: opt.logoB, palette: opt.paletteB };
}
function chips() {
  return '<span class="chips" aria-hidden="true"><i></i><i></i><i></i><i></i></span>';
}
function picker(side, kind) {
  const key = kind + (side === 'B' ? 'B' : '');
  const items = kind === 'logo' ? logos : palettes;
  const label = kind === 'logo' ? 'Знак' : 'Палитра';
  return `<label class="picker">${kind === 'logo' ? symbol(opt[key]) : chips()}
    <select aria-label="${label} ${side}" data-style="${key}">
    ${Object.entries(items)
      .map(
        ([id, value]) =>
          `<option value="${id}" ${id === opt[key] ? 'selected' : ''}>${kind === 'logo' ? value[0] : value}</option>`,
      )
      .join('')}
    </select></label>`;
}
function styleBar() {
  const split = opt.split === 'on';
  return `<div class="bar-options">${(split ? ['A', 'B'] : ['A'])
    .map(
      (side) =>
        `<div class="bar-group row" data-palette="${look(side).palette}">
      ${split ? `<b>${side}</b>` : ''}${picker(side, 'logo')}${picker(side, 'palette')}</div>`,
    )
    .join('')}</div>
    <div class="row">${split ? tool('style:swap', 'Поменять A и B местами', 'swap') : ''}
    ${btn('style:toggle', split ? 'Только A' : 'Сравнить стили', 'duo', 'secondary')}</div>`;
}
function specimen(side) {
  const { logo, palette } = look(side);
  const approved = logo === brandStyle.logo && palette === brandStyle.palette;
  return `<button data-do="style:${side}" class="proof" aria-pressed="${side === target}" data-palette="${palette}">
    <span class="row proof-head"><b>${side}</b> ${palettes[palette]} ${approved ? '<small class="official">Стиль Zann</small>' : ''} ${side === target ? icon('check') : ''}</span>
    <span class="proof-body">
      <span class="large-logo">${symbol(logo)}</span>
      <span class="proof-info"><strong>${logos[logo][0]}</strong>
        <span>${logos[logo][1]}</span>
        <span class="sizes">${[16, 24, 40].map((size) => `<span class="s${size}">${symbol(logo)}<small>${size} px</small></span>`).join('')}</span>
      </span>
    </span>
  </button>`;
}
function studio() {
  const { logo, palette } = look(target);
  return `<div class="studio">
    <div class="proofs">${specimen('A')}${specimen('B')}</div>
    <div class="studio-title"><h3>Знак для ${target}</h3>${btn('style:swap', 'Поменять местами', 'swap')}</div>
    <div class="marks" data-palette="${palette}">
      ${Object.entries(logos)
        .map(
          ([id, [name]]) => `<button data-do="pickLogo:${id}" aria-pressed="${id === logo}">
        ${symbol(id)}<span>${name}</span></button>`,
        )
        .join('')}
    </div>
    <div class="studio-title"><h3>Палитра для ${target}</h3><small>${opt.theme === 'dark' ? 'Тёмная тема' : 'Светлая тема'}</small></div>
    <div class="palettes">
      ${Object.entries(palettes)
        .map(
          ([
            id,
            name,
          ]) => `<button data-do="pickPalette:${id}" data-palette="${id}" aria-pressed="${id === palette}">
        <span>${name} ${id === palette ? icon('check') : ''}</span>${chips()}</button>`,
        )
        .join('')}
    </div>
  </div>`;
}
function setSplit(on) {
  opt.split = on ? 'on' : 'off';
  if (on && opt.device === 'compare') opt.device = 'desktop';
}
function changeStyle(k, v) {
  if (k === 'pickLogo') opt[target === 'A' ? 'logo' : 'logoB'] = v;
  if (k === 'pickPalette') opt[target === 'A' ? 'palette' : 'paletteB'] = v;
  if (k === 'style') {
    if (v === 'swap') {
      [opt.logo, opt.logoB] = [opt.logoB, opt.logo];
      [opt.palette, opt.paletteB] = [opt.paletteB, opt.palette];
    }
    if (v === 'A' || v === 'B') target = v;
    if (v === 'toggle') setSplit(opt.split !== 'on');
    if (v === 'preview') {
      setSplit(true);
      return openPage('vault');
    }
  }
  render();
  $(`[data-do="${k}:${v}"]`)?.focus({ preventScroll: true });
}
document.addEventListener('change', (e) => {
  const key = e.target.dataset.style;
  if (!key) return;
  opt[key] = e.target.value;
  render();
  $(`[data-style="${key}"]`).focus({ preventScroll: true });
});

// Match the same viewport in both versions while comparing styles.
document.getElementById('stage').addEventListener(
  'scroll',
  (e) => {
    const source = e.target;
    if (opt.split !== 'on' || !source.matches('.results,.navitems,.formscroll,.detailbody,.standalone'))
      return;
    const other = source.closest('.frame').dataset.slot === 'A' ? 'B' : 'A';
    const peer = $(`[data-slot="${other}"] .${source.classList[0]}`);
    if (peer && peer.scrollTop !== source.scrollTop) peer.scrollTop = source.scrollTop;
  },
  true,
);
