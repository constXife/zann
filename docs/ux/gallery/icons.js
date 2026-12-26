// One stroke vocabulary for the gallery. Site marks below are fictional.
const paths = {
  duo: 'M3 5h7v14H3zM14 5h7v14h-7z',
  swap: 'M3 8h17l-4-4M21 16H4l4 4',
  vault: 'M4 3h16q2 0 2 2v14q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM6 8v2m0 4v2M13 8a4 4 0 1 0 .01 0M13 12l4-4',
  search: 'M10 3a7 7 0 1 0 .01 0M15 15l6 6',
  key: 'M15 3a6 6 0 1 1-2 11.65L10 18H7v3H3v-4l6.4-6.2A6 6 0 0 1 15 3ZM16 8h.5',
  card: 'M5 5h14q3 0 3 3v8q0 3-3 3H5q-3 0-3-3V8q0-3 3-3ZM2 10h20M6 15h3',
  edit: 'm15 5 4 4M4 16 17 3q1-1 2 0l2 2q1 1 0 2L8 20l-5 1Z',
  dice: 'M6 3h12q3 0 3 3v12q0 3-3 3H6q-3 0-3-3V6q0-3 3-3ZM8 8h.5m7 0h.5M12 12h.5M8 16h.5m7 0h.5',
  lock: 'M7 10V7a5 5 0 0 1 10 0v3M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2ZM12 14v3',
  archive: 'M3 4h18v5H3zM5 9v11h14V9M10 13h4',
  browser: 'M4 4h16q2 0 2 2v12q0 2-2 2H4q-2 0-2-2V6q0-2 2-2ZM2 9h20M6 6.5h.1m3 0h.1',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  layers: 'm12 3 10 5-10 5L2 8ZM2 12l10 5 10-5M2 16l10 5 10-5',
  sun: 'M12 7a5 5 0 1 0 .01 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  moon: 'M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z',
  reset: 'M3 10a9 9 0 1 1 2 8M3 4v6h6',
  desktop: 'M3 4h18v13H3zM12 17v4M8 21h8',
  tablet: 'M6 2h12q2 0 2 2v16q0 2-2 2H6q-2 0-2-2V4q0-2 2-2ZM11 19h2',
  phone: 'M8 2h8q2 0 2 2v16q0 2-2 2H8q-2 0-2-2V4q0-2 2-2ZM11 19h2',
  compare: 'M2 4h13v16H2zM18 9h4v11h-4z',
  down: 'm7 10 5 5 5-5',
  right: 'm10 7 5 5-5 5',
  back: 'm14 6-6 6 6 6',
  plus: 'M5 12h14M12 5v14',
  close: 'M6 6l12 12M18 6 6 18',
  check: 'm4 12 5 5L20 6',
  star: 'm12 2 3 6.5 7 1-5 5 1 7-6-3.5-6 3.5 1-7-5-5 7-1Z',
  time: 'M12 3a9 9 0 1 0 .01 0M12 7v5l3 2',
  note: 'M5 3h10l4 4v14H5zM9 11h6m-6 4h4M14 3v5h5',
  folder: 'M2 5h8l2 2h10v12H2Z',
  code: 'm7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16',
  copy: 'M9 9h12v12H9zM15 5V3H3v12h2',
  eye: 'M2 12q10-15 20 0-10 15-20 0ZM12 9a3 3 0 1 0 .01 0',
  hide: 'M2 2l20 20M9 5q8-2 13 7l-3 4M5 7l-3 5q5 9 13 7',
  filter: 'M3 7h3m4 0h11M3 17h11m4 0h3M8 5a2 2 0 1 0 .01 0M16 15a2 2 0 1 0 .01 0',
  cloud: 'M6 18a5 5 0 0 1 0-10 7 7 0 0 1 13 2 4 4 0 0 1 0 8M9 15l2 2 4-4',
  alert: 'M12 3 2 20h20ZM12 9v4m0 3v.3',
  menu: 'M4 6h16M4 12h16M4 18h16',
  book: 'M12 6Q7 3 2 5v15q5-2 10 1 5-3 10-1V5q-5-2-10 1v15',
  trash: 'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
  expand: 'M4 9V4h5m6 0h5v5M4 15v5h5m6 0h5v-5',
  compact: 'M4 6h16M4 10h16M4 14h16M4 18h16',
};
function icon(name) {
  return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
}

const marks = {
  atlas: 'M3 25 16 5l13 20h-6l-7-11-7 11Zm10 0 3-5 3 5Z',
  orbit: 'M16 4a12 12 0 1 0 .01 0M16 10a6 6 0 1 1-.01 0M3 7h5v5H3Z',
  forma: 'M7 5h20l-5 7H7Zm0 9h14l-5 7H7Zm0 9h8l-8 6Z',
  prism: 'M3 23 14 5l4 7-7 11Zm11 0 6-9 7 12H12Z',
  north: 'M16 3 19 13 29 16 19 19 16 29 13 19 3 16 13 13Z',
  mint: 'M5 24V8l11 10L27 8v16h-6v-5l-5 5-5-5v5Z',
};
function mark(name) {
  const shape = marks[name];
  return `<span class="mark ${name}">${
    shape
      ? `<svg viewBox="0 0 32 32" aria-hidden="true"><path fill-rule="evenodd" fill="currentColor" d="${shape}"/></svg>`
      : icon(name)
  }</span>`;
}
