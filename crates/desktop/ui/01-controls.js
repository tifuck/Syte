window.Controls = (() => {
  'use strict';
  const shapes = {
    overview: 'M5 3h3q2 0 2 2v3q0 2-2 2H5q-2 0-2-2V5q0-2 2-2ZM16 3h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2V5q0-2 2-2ZM5 14h3q2 0 2 2v3q0 2-2 2H5q-2 0-2-2v-3q0-2 2-2ZM16 14h3q2 0 2 2v3q0 2-2 2h-3q-2 0-2-2v-3q0-2 2-2Z',
    alerts: 'M12 3 22 20H2Z M12 9v5m0 3v.2',
    processes: 'M12 2 21 7v10l-9 5-9-5V7Z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    pulse: 'M2 12h5l3-8 4 16 3-8h5',
    history: 'M4 8a9 9 0 1 1-.4 7M4 3v5h5m3-1v5l3 2',
    network: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M3 12h18 M12 3q-8 9 0 18 8-9 0-18',
    files: 'M6 3h8l5 5v13H6Z M14 3v5h5',
    quarantine: 'M4 5h16v14H4Z M4 10h16 M10 14h4',
    allowlist: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M8 12l3 3 5-6',
    response: 'M6 3h12v18H6Z M9 8h6m-6 4h6m-6 4h3',
    rules: 'M4 6l1.5 1.5L8 4.5 M11 6h9 M4 12l1.5 1.5L8 10.5 M11 12h9 M4 18l1.5 1.5L8 16.5 M11 18h9',
    settings: 'M3 7h3m6 0h9M3 17h9m6 0h3M12 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM18 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
    search: 'M16 10a6 6 0 1 1-12 0 6 6 0 1 1 12 0 M14.5 14.5 20 20',
    bell: 'M4 18h16l-2-3V9a6 6 0 0 0-12 0v6Z M10 21h4',
    refresh: 'M20 5v6h-6 M20 11a8 8 0 1 0-2 7',
    host: 'M3 4h18v13H3Z M8 21h8m-4 0v-4',
    shield: 'M12 2l8 3v6q0 7-8 11Q4 18 4 11V5z',
    right: 'M4 12h16m-6-6 6 6-6 6',
    menu: 'M4 6h16M4 12h16M4 18h16',
    close: 'M6 6l12 12M18 6 6 18',
    info: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M12 11v5m0-9v.2'
  };

  function icon(name, size = 16) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    const path = document.createElementNS(ns, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('width', size);
    svg.setAttribute('height', size);
    svg.classList.add('icon');
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');
    path.setAttribute('stroke-width', '1.65');
    path.setAttribute('d', shapes[name]);
    svg.append(path);
    return svg;
  }

  function el(tag, className = '', content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content != null) node.textContent = content;
    return node;
  }

  function button(label, run, className) {
    const node = el('button', className, label);
    node.type = 'button';
    node.addEventListener('click', run);
    return node;
  }

  // Same-named programs share a color; numbered workers count as one name.
  function tile(name) {
    const node = el('span', 'tile');
    node.setAttribute('aria-hidden', 'true');
    node.dataset.letter = (name.match(/[\p{L}\p{N}]/u)?.[0] ?? '?').toUpperCase();
    let hue = 0;
    for (const ch of name.replace(/[-_.\d]+$/, '')) hue = (hue * 31 + ch.codePointAt(0)) % 8;
    node.classList.add(`tile-${hue}`);
    return node;
  }

  function glyph(symbol, tone = '') {
    const node = el('span', `tile glyph ${tone}`);
    node.setAttribute('aria-hidden', 'true');
    node.append(icon(symbol, 19));
    return node;
  }

  function uptime(ns) {
    const seconds = Math.floor(Number(ns) / 1e9);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    if (hours >= 24) return `${Math.floor(hours / 24)}d ${hours % 24}h`;
    if (hours) return `${hours}h ${minutes % 60}m`;
    return minutes ? `${minutes}m ${seconds % 60}s` : `${seconds}s`;
  }

  return Object.freeze({ icon, el, button, tile, glyph, uptime });
})();
