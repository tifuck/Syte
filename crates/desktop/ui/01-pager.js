// Window the loaded result set, independently of the agent's read cursors.
window.createPager = (list, signal, options) => {
  'use strict';
  const { label, limit = Infinity, render, onTurn } = options;
  const { el, icon, button } = window.Controls;
  const footer = el('div', 'page-footer');
  footer.setAttribute('role', 'navigation');
  footer.setAttribute('aria-label', `${label} pages`);
  const range = el('span', 'page-range');
  range.setAttribute('role', 'status');
  const previous = button('', () => turn(start - size), 'icon-button');
  const next = button('', () => turn(end), 'icon-button');
  for (const [node, name] of [[previous, 'Previous'], [next, 'Next']]) {
    node.setAttribute('aria-label', `${name} page`);
    node.title = `${name} page`;
    node.append(icon('right'));
  }
  const jump = el('input');
  jump.type = 'text';
  jump.inputMode = 'numeric';
  jump.autocomplete = 'off';
  jump.maxLength = 6;
  jump.addEventListener('focus', () => jump.select());
  const total = el('span');
  jump.title = 'Go to page';
  footer.append(range, previous, jump, total, next);
  footer.hidden = true;
  list.classList.add('page-list');

  let count = 0;
  let anchor = 0;
  let size = 1;
  let start = 0;
  let end = 0;

  function layout(force = false) {
    if (signal.aborted || !count) return;
    const row = parseFloat(getComputedStyle(list).getPropertyValue('--page-row'));
    // Hidden list panes keep their last capacity until they become visible again.
    if (list.clientHeight && row > 0) size = Math.max(1, Math.min(limit, Math.floor(list.clientHeight / row)));
    const page = Math.floor(anchor / size);
    const pages = Math.ceil(count / size);
    const first = page * size;
    const last = Math.min(count, first + size);
    if (!force && first === start && last === end) return;
    start = first;
    end = last;
    if (render) render(start, end);
    else {
      for (let i = 0; i < list.children.length; i++) {
        const hidden = i < start || i >= end;
        if (list.children[i].hidden !== hidden) list.children[i].hidden = hidden;
      }
    }
    list.scrollTop = 0;
    range.textContent = `${start + 1}–${end} of ${count}`;
    jump.value = String(page + 1);
    jump.setAttribute('aria-label', `Page ${page + 1} of ${pages}. Enter a page number`);
    total.textContent = `/ ${pages}`;
    previous.disabled = start === 0;
    next.disabled = end === count;
    jump.style.setProperty('--digits', String(pages).length);
    jump.disabled = pages === 1;
  }

  function reveal(index) {
    if (index < 0 || index >= count) return;
    anchor = index;
    if (index < start || index >= end) layout();
  }

  function turn(index) {
    if (index < 0 || index >= count || signal.aborted) return;
    const focused = document.activeElement;
    const inList = list.contains(focused);
    reveal(index);
    onTurn?.(start, end);
    if (inList) list.querySelector('[tabindex="0"]:not([hidden])')?.focus({ preventScroll: true });
    else if (focused === next && next.disabled) previous.focus();
    else if (focused === previous && previous.disabled) next.focus();
  }

  function commit() {
    if (/^\d+$/.test(jump.value)) {
      const page = Number(jump.value) - 1;
      if (page !== Math.floor(start / size)) turn(page * size);
    }
    jump.value = String(Math.floor(start / size) + 1);
  }
  jump.addEventListener('change', commit);
  jump.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.stopPropagation();
      jump.value = String(Math.floor(start / size) + 1);
      jump.select();
    } else if (event.key === 'Enter') {
      event.preventDefault();
      commit();
      jump.select();
    }
  });
  function keydown(event) {
    if (!count || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key !== 'PageUp' && event.key !== 'PageDown') return;
    event.preventDefault();
    turn(event.key === 'PageUp' ? start - size : end);
  }
  list.addEventListener('keydown', keydown);
  footer.addEventListener('keydown', keydown);
  const observer = new ResizeObserver(() => layout());
  observer.observe(list);
  signal.addEventListener('abort', () => observer.disconnect(), { once: true });
  return {
    footer, reveal,
    get start() { return start; },
    get end() { return end; },
    reset(length, index = 0) {
      count = length;
      anchor = Math.max(0, Math.min(index, count - 1));
      footer.hidden = !count;
      if (count) layout(true);
      else start = end = 0;
    }
  };
};
