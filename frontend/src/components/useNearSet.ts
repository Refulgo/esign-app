import { useEffect, useState, type DependencyList, type RefObject } from "react";

/**
 * Tracks which children of `root` marked with `data-{attr}="<n>"` are within
 * `rootMargin` of its viewport. Re-observes when `deps` change (e.g. the page
 * list). Used to render only pages and thumbnails near the visible area.
 */
export function useNearSet(root: RefObject<HTMLElement | null>, attr: string, rootMargin: string, deps: DependencyList, initial: number[] = []) {
  const [near, setNear] = useState<Set<number>>(() => new Set(initial));
  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) =>
        setNear((prev) => {
          const next = new Set(prev);
          for (const e of entries) {
            const n = Number((e.target as HTMLElement).dataset[attr]);
            if (e.isIntersecting) next.add(n);
            else next.delete(n);
          }
          return next;
        }),
      { root: el, rootMargin },
    );
    el.querySelectorAll(`[data-${attr}]`).forEach((t) => io.observe(t));
    return () => io.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return near;
}
