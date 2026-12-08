/** Where an element is in the window, for menus shown from it (the share menu). */
export function rectOf(el: Element) {
  const r = el.getBoundingClientRect();
  return { x: r.left, y: r.top, w: r.width, h: r.height };
}
