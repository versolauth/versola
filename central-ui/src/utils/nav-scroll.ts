/** Scrolls the sidebar's own list, never the page, so the current item is in view: on a short window the list is taller than it. */
export function showCurrentItem(root: ParentNode) {
  const list = root.querySelector<HTMLElement>('.nav-scroll');
  const item = root.querySelector<HTMLElement>('.nav-item.active');
  if (!list || !item) return;
  const from = list.getBoundingClientRect();
  const box = item.getBoundingClientRect();
  if (box.top < from.top) list.scrollTop -= from.top - box.top + 12;
  else if (box.bottom > from.bottom) list.scrollTop += box.bottom - from.bottom + 12;
}
