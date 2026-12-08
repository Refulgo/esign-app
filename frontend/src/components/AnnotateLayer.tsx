import { memo, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import type { Annot, NewAnnotation } from "../api";
import { usePageViewport, viewportRects, type BoxRect, type PageViewport, type PDFDocumentProxy } from "../pdf/pdf";
import { strokePath, type Point } from "./HandSignature";
import { cx } from "./ui/Button";

export type AnnotTool = "select" | "highlight" | "note" | "ink";

/** A new annotation not saved yet, with a local id ("new:N"). */
export type PendingAnnot = NewAnnotation & { id: string };

/** Ink pen width, in points. */
export const INK_WIDTH = 2;
/** A note's icon size, in points (Go's annots.noteSize). */
const NOTE_SIZE = 20;

/**
 * Annotation editing over the pages: new annotations not saved yet are
 * drawn here (saved ones and edits are drawn by the draft Go serves), and,
 * while active, the tools add or select them. The annotations and the
 * selection go to each page separately (see PageView).
 */
export interface Annotate {
  /** The tools respond; otherwise pending annotations are only shown. */
  active: boolean;
  tool: AnnotTool;
  /** RGB, 0–1. */
  color: number[];
  onAdd: (a: NewAnnotation) => void;
  onSelect: (id: string | null) => void;
}

export const css = (c: number[] | null | undefined) => (c && c.length === 3 ? `rgb(${c.map((v) => Math.round(v * 255)).join(" ")})` : "rgb(255 217 51)");

interface Props {
  pdf: PDFDocumentProxy;
  pageNumber: number;
  zoom: number;
  rotation: number;
  annotate: Annotate;
  /** This page's new annotations, saved ones that can be selected, and the selection when it is on this page. */
  pending: PendingAnnot[];
  existing: Annot[];
  selected: string | null;
}

export function AnnotateLayer({ pdf, pageNumber, zoom, rotation, annotate, pending, existing, selected }: Props) {
  const { active, tool, color, onAdd, onSelect } = annotate;
  const vp = usePageViewport(pdf, pageNumber, zoom, rotation);
  const layer = useRef<HTMLDivElement>(null);
  const [stroke, setStroke] = useState<Point[] | null>(null);

  // Highlight: the text selection on this page, when the mouse is released.
  useEffect(() => {
    if (!active || tool !== "highlight" || !vp) return;
    const onUp = () => {
      const page = layer.current?.parentElement;
      const sel = window.getSelection();
      if (!page || !sel || sel.isCollapsed || sel.rangeCount === 0) return;
      const quads = selectionQuads(sel.getRangeAt(0), page.getBoundingClientRect(), vp);
      if (quads.length === 0) return;
      onAdd({ kind: "highlight", page: pageNumber, color, contents: "", quads, at: [0, 0], strokes: null, width: 0 });
      // Every page has read the selection by then.
      setTimeout(() => sel.removeAllRanges());
    };
    document.addEventListener("mouseup", onUp);
    return () => document.removeEventListener("mouseup", onUp);
  }, [active, tool, vp, color, pageNumber, onAdd]);

  const at = (e: ReactPointerEvent): Point => {
    const r = e.currentTarget.getBoundingClientRect();
    return [Math.round((e.clientX - r.left) * 10) / 10, Math.round((e.clientY - r.top) * 10) / 10];
  };
  const toPdf = (p: Point): [number, number] => {
    const [x, y] = vp!.convertToPdfPoint(p[0], p[1]) as number[];
    return [Math.round(x * 100) / 100, Math.round(y * 100) / 100];
  };
  const onDown = (e: ReactPointerEvent) => {
    if (e.button !== 0 || !vp) return;
    if (tool === "ink") {
      e.currentTarget.setPointerCapture(e.pointerId);
      setStroke([at(e)]);
    } else if (tool === "note") {
      onAdd({ kind: "note", page: pageNumber, color, contents: "", quads: null, at: toPdf(at(e)), strokes: null, width: 0 });
    } else if (tool === "select") {
      onSelect(null);
    }
  };
  const onMove = (e: ReactPointerEvent) => {
    if (!stroke) return;
    const p = at(e);
    const last = stroke[stroke.length - 1];
    if (Math.hypot(p[0] - last[0], p[1] - last[1]) < 1.5) return;
    setStroke([...stroke, p]);
  };
  const onUp = () => {
    if (!stroke || !vp) return;
    setStroke(null);
    onAdd({ kind: "ink", page: pageNumber, color, contents: "", quads: null, at: [0, 0], strokes: [stroke.map(toPdf)], width: INK_WIDTH });
  };

  // What can be selected: saved annotations, and new ones (notes are their own buttons).
  const selectable = useMemo<{ id: string; title: string; box: BoxRect }[]>(() => {
    if (!vp) return [];
    const saved = viewportRects(vp, existing.map((a) => a.rect)).map((box, i) => ({ id: existing[i].id, title: `${existing[i].contents || subtypeLabel(existing[i].subtype)}: select`, box }));
    const fresh = pending.filter((a) => a.kind !== "note").map((a) => ({ id: a.id, title: "Select (not saved yet)", box: pendingBox(a, vp) }));
    return [...saved, ...fresh];
  }, [vp, existing, pending]);
  // Only the ink and note tools draw on the page; highlighting selects text
  // through the text layer below.
  const captures = active && (tool === "ink" || tool === "note" || tool === "select");

  return (
    <div
      ref={layer}
      className={cx("absolute inset-0 z-20", captures ? (tool === "select" ? "" : "cursor-crosshair") : "pointer-events-none")}
      onPointerDown={captures ? onDown : undefined}
      onPointerMove={captures ? onMove : undefined}
      onPointerUp={captures ? onUp : undefined}
      onPointerCancel={() => setStroke(null)}
    >
      {vp && (
        <svg className="pointer-events-none absolute inset-0 size-full mix-blend-multiply" aria-hidden>
          {pending.map((a) => (
            <PendingShape key={a.id} a={a} vp={vp} zoom={zoom} selected={a.id === selected} />
          ))}
          {stroke && <path d={strokePath(stroke)} fill="none" stroke={css(color)} strokeWidth={INK_WIDTH * zoom} strokeLinecap="round" strokeLinejoin="round" />}
        </svg>
      )}
      {vp &&
        pending
          .filter((a) => a.kind === "note")
          .map((a) => {
            const [x, y] = vp.convertToViewportPoint(a.at[0], a.at[1]) as number[];
            return (
              <button
                key={a.id}
                type="button"
                title="Comment (not saved yet)"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={() => onSelect(a.id)}
                style={{ left: x, top: y, width: NOTE_SIZE * zoom, height: NOTE_SIZE * zoom, background: css(a.color) }}
                className={cx("absolute flex items-center justify-center rounded-[3px] border border-black/40 shadow-sm", a.id === selected && "ring-2 ring-accent ring-offset-1")}
              >
                <NoteLines />
              </button>
            );
          })}
      {selectable.map(({ id, title, box }) =>
        active && tool === "select" ? (
          <button
            key={id}
            type="button"
            title={title}
            onPointerDown={(e) => e.stopPropagation()}
            onClick={() => onSelect(id)}
            style={box}
            className={cx("absolute rounded-sm hover:ring-2 hover:ring-accent/50", id === selected && "ring-2 ring-accent")}
          />
        ) : id === selected ? (
          <div key={id} style={box} className="pointer-events-none absolute rounded-sm ring-2 ring-accent" />
        ) : null,
      )}
    </div>
  );
}

function NoteLines() {
  return (
    <svg viewBox="0 0 20 20" className="size-full" aria-hidden>
      <path d="M4.5 5.5h11M4.5 8.5h11M4.5 11.5h7.5" stroke="rgb(0 0 0 / 0.55)" strokeWidth="1" />
    </svg>
  );
}

const PendingShape = memo(function PendingShape({ a, vp, zoom, selected }: { a: PendingAnnot; vp: PageViewport; zoom: number; selected: boolean }) {
  const pt = (x: number, y: number) => (vp.convertToViewportPoint(x, y) as number[]).map((v) => v.toFixed(1)).join(",");
  if (a.kind === "highlight") {
    return (
      <g fill={css(a.color)} opacity={selected ? 0.85 : 1}>
        {(a.quads ?? []).map((q, i) => (
          <polygon key={i} points={[pt(q[0], q[1]), pt(q[2], q[3]), pt(q[6], q[7]), pt(q[4], q[5])].join(" ")} />
        ))}
      </g>
    );
  }
  if (a.kind === "ink") {
    return (
      <g fill="none" stroke={css(a.color)} strokeWidth={(a.width || INK_WIDTH) * zoom} strokeLinecap="round" strokeLinejoin="round">
        {(a.strokes ?? []).map((st, i) => (
          <path key={i} d={strokePath((st ?? []).map((p) => vp.convertToViewportPoint(p[0], p[1]) as Point))} />
        ))}
      </g>
    );
  }
  return null;
});

/** The CSS box around a pending highlight or drawing. */
function pendingBox(a: PendingAnnot, vp: PageViewport) {
  const pts: number[][] = [];
  for (const q of a.quads ?? []) for (let i = 0; i < 8; i += 2) pts.push(vp.convertToViewportPoint(q[i], q[i + 1]) as number[]);
  for (const st of a.strokes ?? []) for (const p of st ?? []) pts.push(vp.convertToViewportPoint(p[0], p[1]) as number[]);
  const pad = 3;
  const xs = pts.map((p) => p[0]);
  const ys = pts.map((p) => p[1]);
  const left = Math.min(...xs) - pad;
  const top = Math.min(...ys) - pad;
  return { left, top, width: Math.max(...xs) + pad - left, height: Math.max(...ys) + pad - top };
}

/**
 * The selection's lines on this page as highlight quads in PDF user space:
 * the client rectangles inside the page, merged per line.
 */
function selectionQuads(range: Range, page: DOMRect, vp: PageViewport): number[][] {
  const rects = textRects(range)
    .map((r) => ({ left: Math.max(r.left, page.left) - page.left, right: Math.min(r.right, page.right) - page.left, top: Math.max(r.top, page.top) - page.top, bottom: Math.min(r.bottom, page.bottom) - page.top }))
    .filter((r) => r.right - r.left > 1 && r.bottom - r.top > 1)
    .sort((a, b) => a.top - b.top || a.left - b.left);
  // Merge rectangles on the same line (overlapping vertically by most of
  // their height) and touching or overlapping horizontally.
  const lines: typeof rects = [];
  for (const r of rects) {
    const l = lines.find((l) => Math.min(l.bottom, r.bottom) - Math.max(l.top, r.top) > 0.6 * Math.min(l.bottom - l.top, r.bottom - r.top) && r.left <= l.right + 4 && r.right >= l.left - 4);
    if (l) {
      l.left = Math.min(l.left, r.left);
      l.right = Math.max(l.right, r.right);
      l.top = Math.min(l.top, r.top);
      l.bottom = Math.max(l.bottom, r.bottom);
    } else lines.push({ ...r });
  }
  const pdf = (x: number, y: number) => (vp.convertToPdfPoint(x, y) as number[]).map((v) => Math.round(v * 100) / 100);
  // Upper-left, upper-right, lower-left, lower-right, as the reader sees the page.
  return lines.map((l) => [...pdf(l.left, l.top), ...pdf(l.right, l.top), ...pdf(l.left, l.bottom), ...pdf(l.right, l.bottom)]);
}

/**
 * The client rectangles of the text the range selects: its text nodes only,
 * not the elements around them (PDF.js stretches one over the page while
 * selecting).
 */
function textRects(range: Range): DOMRect[] {
  const root = range.commonAncestorContainer;
  const out: DOMRect[] = [];
  const add = (node: Text) => {
    const r = document.createRange();
    r.selectNodeContents(node);
    if (node === range.startContainer) r.setStart(node, range.startOffset);
    if (node === range.endContainer) r.setEnd(node, range.endOffset);
    out.push(...r.getClientRects());
  };
  if (root.nodeType === Node.TEXT_NODE) {
    add(root as Text);
    return out;
  }
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (range.intersectsNode(n) && (n.textContent ?? "").trim() !== "") add(n as Text);
  }
  return out;
}

/** A plain name for an annotation type. */
export function subtypeLabel(subtype: string): string {
  switch (subtype) {
    case "Text":
      return "Comment";
    case "FreeText":
      return "Text box";
    case "Ink":
      return "Drawing";
    case "StrikeOut":
      return "Strikethrough";
    case "Square":
      return "Rectangle";
    case "Circle":
      return "Oval";
    default:
      return subtype;
  }
}
