import { useState } from "react";
import type { BoxRect } from "../pdf/pdf";

/**
 * Drawing a box on a page with the pointer: spread `handlers` on the layer,
 * show `box` while dragging; `onDone` gets the box (in the layer's CSS
 * pixels) and where the drag started.
 */
export function useDragBox(onDone: (box: BoxRect, start: { x: number; y: number }) => void, enabled = true) {
  const [drag, setDrag] = useState<{ x: number; y: number; box: BoxRect } | null>(null);
  const at = (e: React.PointerEvent) => {
    const r = e.currentTarget.getBoundingClientRect();
    return { x: Math.min(Math.max(e.clientX - r.left, 0), r.width), y: Math.min(Math.max(e.clientY - r.top, 0), r.height) };
  };
  const handlers = {
    onPointerDown: (e: React.PointerEvent) => {
      if (e.button !== 0 || !enabled) return;
      e.currentTarget.setPointerCapture(e.pointerId);
      const p = at(e);
      setDrag({ ...p, box: { left: p.x, top: p.y, width: 0, height: 0 } });
    },
    onPointerMove: (e: React.PointerEvent) => {
      if (!drag) return;
      const p = at(e);
      setDrag({ ...drag, box: { left: Math.min(p.x, drag.x), top: Math.min(p.y, drag.y), width: Math.abs(p.x - drag.x), height: Math.abs(p.y - drag.y) } });
    },
    onPointerUp: () => {
      if (!drag) return;
      setDrag(null);
      onDone(drag.box, { x: drag.x, y: drag.y });
    },
    onPointerCancel: () => setDrag(null),
  };
  return { box: drag?.box ?? null, handlers };
}

/** The × in the corner of a box on a page, which removes it. */
export function RemoveBadge({ title, onClick }: { title: string; onClick: () => void }) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      className="absolute -top-2.5 -right-2.5 flex size-5 items-center justify-center rounded-full bg-fg text-[11px] leading-none text-bg shadow"
    >
      ×
    </button>
  );
}
