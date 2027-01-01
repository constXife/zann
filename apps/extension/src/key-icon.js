// Shared packaged Zann Keyhole vector, independent of platform font glyph coverage.
export function keyIcon(document) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  for (const [name, value] of Object.entries({ viewBox: '0 0 16 16', width: '16', height: '16', fill: 'currentColor', 'aria-hidden': 'true' })) svg.setAttribute(name, value);
  const group = document.createElementNS(ns, 'g');
  group.setAttribute('transform', 'translate(8.1 8.15) scale(0.163) translate(-50 -50.5) rotate(32 50 54)');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('fill-rule', 'evenodd');
  path.setAttribute('d', 'M44.5 29C31 25.5 21.5 34.5 24 46.5C36.5 47.5 35.5 60 24 58C11.5 73 20.5 96.5 50 96.5C79.5 96.5 88.5 73 76 58C64.5 60 63.5 47.5 76 46.5C78.5 34.5 69 25.5 55.5 29L55.5 16L61 16A3.2 3.2 0 0 0 61 9.5L56 9.5L57 4.5Q50 -0.5 43 4.5L44 9.5L39 9.5A3.2 3.2 0 0 0 39 16L44.5 16Z M44 63a11 11 0 1 1 12 0L60.5 85.5H39.5Z');
  group.append(path); svg.append(group); return svg;
}
