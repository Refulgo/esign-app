import { forwardRef, memo, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef } from "react";
import type { SignatureStatus } from "../types";
import type { PDFDocumentProxy, PageSize } from "../pdf/pdf";
import { highlightSpans, pageRotation, rotated, toPdfRect, useRenderedPage, useViewportRects } from "../pdf/pdf";
import type { Annot, SignTarget } from "../api";
import { AnnotateLayer, type Annotate, type PendingAnnot } from "./AnnotateLayer";
import { FormLayer } from "./FormLayer";
import { RemoveBadge, useDragBox } from "./DragBox";
import { FormDesignLayer, type FieldBox, type FieldKind } from "./FormDesign";
import type { FormSpot, Forms } from "../screens/useForms";
import type { PageDiff } from "../pdf/diff";
import type { Tool } from "./DocToolbar";
import { cx } from "./ui/Button";
import { statusMark } from "./ui/Status";
import { useNearSet } from "./useNearSet";
import { clampZoom } from "./zoom";

const GAP = 24; // px between pages

/** A point of a page kept under the pointer while zooming: fractions of the page box, and the pointer in the scroller. */
interface ZoomAnchor {
  page: number;
  fx: number;
  fy: number;
  px: number;
  py: number;
}

/** The point of the page at (x, y) in the window (in a gap, of the nearest page vertically). */
function anchorAt(root: HTMLElement, inner: HTMLElement, x: number, y: number): ZoomAnchor {
  let page = document.elementFromPoint(x, y)?.closest<HTMLElement>("[data-page]") ?? null;
  if (page && !inner.contains(page)) page = null;
  if (!page) {
    let best = Infinity;
    for (const el of inner.querySelectorAll<HTMLElement>("[data-page]")) {
      const b = el.getBoundingClientRect();
      const d = y < b.top ? b.top - y : y > b.bottom ? y - b.bottom : 0;
      if (d < best) [page, best] = [el, d];
      if (b.top > y) break;
    }
  }
  const r = root.getBoundingClientRect();
  const b = page?.getBoundingClientRect();
  return {
    page: page ? Number(page.dataset.page) : 1,
    fx: b ? (x - b.left) / b.width : 0,
    fy: b ? (y - b.top) / b.height : 0,
    px: x - r.left,
    py: y - r.top,
  };
}

/** A pinch in progress: previewed with a CSS transform, applied as a new zoom when it ends. */
interface Pinch {
  factor: number; // relative to the zoom when it started
  base: number; // factor when the current WebKit gesture started
  anchor: ZoomAnchor;
}

/** WebKit's trackpad pinch event (not in lib.dom). */
type GestureEvent = UIEvent & { scale: number; clientX: number; clientY: number };

/** A signed field drawn over its page; clicking it opens its details. */
export interface SignatureMark {
  id: string;
  label: string;
  page: number;
  rect: number[];
  status: SignatureStatus;
}

const noMarks: SignatureMark[] = [];

/** An empty signature field offered while placing a signature. */
export interface PlacementField {
  name: string;
  /** How the field is shown (an XFA form's caption for it). */
  label: string;
  page: number;
  rect: number[];
}

/** A box for another signer, for your initials on its page, or for another signer's initials, placed but not saved yet. */
export interface PlacementBox {
  kind: "other" | "initials" | "otherInitials";
  id: string;
  page: number;
  rect: number[];
  /** Shown in the box in place of its kind's label ("Signer 2"). */
  label?: string;
  /** An "otherInitials" box's signer: the id of their "other" box. */
  owner?: string;
}

/**
 * Signature placement mode. With the "me" tool, drag a box or pick an empty
 * field to sign; with "other", each drag adds a box for another signer; with
 * "initials", each drag sets where your initials go on that page; with
 * "otherInitials", where another signer's initials go.
 */
export interface Placement {
  mode: "me" | "other" | "initials" | "otherInitials";
  /** Only the empty fields can be picked: no box can be drawn (XFA forms). */
  fieldsOnly?: boolean;
  fields: PlacementField[];
  boxes: PlacementBox[];
  onPlace: (t: SignTarget) => void;
  onRemoveBox: (id: string) => void;
  /** Opens a box for another signer's options. */
  onEditBox?: (id: string) => void;
}

const noFields: PlacementField[] = [];
const noPending: PendingAnnot[] = [];
const noExisting: Annot[] = [];
const noBoxes: PlacementBox[] = [];
const noSpots: FormSpot[] = [];

export interface PageViewHandle {
  scrollToPage: (page: number) => void;
  /** Width available for a page at "fit width". */
  contentWidth: () => number;
  /** The scrolling element (to keep two views in step). */
  scroller: () => HTMLDivElement | null;
}

interface Props {
  pdf: PDFDocumentProxy;
  sizes: PageSize[];
  zoom: number;
  rotation: number;
  tool: Tool;
  highlight: string;
  marks: SignatureMark[];
  onMark: (id: string) => void;
  onCurrentPage: (page: number) => void;
  /** Trackpad pinch (or Ctrl + wheel) asks for this zoom. */
  onZoom: (zoom: number) => void;
  placement?: Placement | null;
  /** Annotations being added or edited (see AnnotateLayer). */
  annotate?: Annotate | null;
  /** New annotations, saved ones that can be selected, and the selected one's id (with annotate). */
  pendingAnnots?: PendingAnnot[];
  existingAnnots?: Annot[];
  selectedAnnot?: string | null;
  /** Differences to outline, by page (comparing revisions; unrotated pages). */
  diffs?: Map<number, PageDiff>;
  /** The form's fields, filled in over the pages (not while placing or annotating). */
  forms?: Forms | null;
  /** Form editing: new fields drawn as boxes, existing ones removed (takes the place of filling in). */
  design?: FormDesign | null;
}

/** Form editing mode (see FormDesignLayer). */
export interface FormDesign {
  kind: FieldKind;
  spots: FormSpot[];
  onBox: (box: FieldBox) => void;
  onRemove: (name: string) => void;
}

/**
 * Continuous page view. Every page gets a correctly sized box; only pages near
 * the viewport have a rendered canvas and text layer. Pages stay white in both
 * themes, like paper.
 */
/**
 * Groups items by page as byPage does, keeping a page's previous array while
 * its items are the same objects, so only the pages whose items changed
 * re-render.
 */
function useStableByPage<T extends { page: number }>(items: T[]): Map<number, T[]> {
  const prev = useRef(new Map<number, T[]>());
  return useMemo(() => {
    const next = byPage(items);
    for (const [page, list] of next) {
      const old = prev.current.get(page);
      if (old && old.length === list.length && old.every((x, i) => x === list[i])) next.set(page, old);
    }
    prev.current = next;
    return next;
  }, [items]);
}

/** The selected annotation's id when it is on a page with these annotations, else null. */
function selectedOn(id: string | null | undefined, pending?: { id: string }[], existing?: { id: string }[]): string | null {
  if (!id) return null;
  return pending?.some((a) => a.id === id) || existing?.some((a) => a.id === id) ? id : null;
}

/** Groups items by their page. */
function byPage<T extends { page: number }>(items: T[]): Map<number, T[]> {
  const m = new Map<number, T[]>();
  for (const x of items) m.set(x.page, [...(m.get(x.page) ?? []), x]);
  return m;
}

export const PageView = forwardRef<PageViewHandle, Props>(function PageView(
  { pdf, sizes, zoom, rotation, tool, highlight, marks, onMark, onCurrentPage, onZoom, placement, annotate, pendingAnnots, existingAnnots, selectedAnnot, diffs, forms, design },
  ref,
) {
  const pendingByPage = useStableByPage(pendingAnnots ?? noPending);
  const existingByPage = useStableByPage(existingAnnots ?? noExisting);
  const annotating = !!annotate?.active;
  // Stable per-page arrays so memoized pages only re-render when theirs change.
  const boxesByPage = useStableByPage(placement?.boxes ?? noBoxes);
  const fieldsByPage = useMemo(() => byPage(placement?.fields ?? []), [placement?.fields]);
  const marksByPage = useMemo(() => byPage(marks), [marks]);
  const showForms = forms && !placement && !annotating && !design ? forms : null;
  const spotsByPage = useStableByPage(design?.spots ?? showForms?.spots ?? noSpots);
  const scroller = useRef<HTMLDivElement>(null);
  // Pages within one screen of the viewport get rendered.
  const near = useNearSet(scroller, "page", "100% 0px", [sizes], [1]);

  useImperativeHandle(ref, () => ({
    scrollToPage: (page) => scroller.current?.querySelector<HTMLElement>(`[data-page="${page}"]`)?.scrollIntoView({ block: "start" }),
    contentWidth: () => (scroller.current?.clientWidth ?? 800) - 64,
    scroller: () => scroller.current,
  }));

  // Current page = the page covering the most of the viewport.
  useEffect(() => {
    const root = scroller.current;
    if (!root) return;
    const ratios = new Map<number, number>();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) ratios.set(Number((e.target as HTMLElement).dataset.page), e.intersectionRatio);
        let best = 0;
        let bestRatio = 0;
        ratios.forEach((r, p) => {
          if (r > bestRatio) [best, bestRatio] = [p, r];
        });
        if (best) onCurrentPage(best);
      },
      { root, threshold: [0, 0.1, 0.25, 0.5, 0.75, 1] },
    );
    root.querySelectorAll("[data-page]").forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [sizes, onCurrentPage]);

  // Pinch to zoom. macOS trackpads send WebKit gesture events, other engines
  // Ctrl + wheel. The content is scaled with CSS while the fingers move, and the
  // pages are rendered once at the final zoom, with the point under the
  // pointer kept in place.
  const content = useRef<HTMLDivElement>(null);
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;
  const onZoomRef = useRef(onZoom);
  onZoomRef.current = onZoom;
  // The point to keep in place once the zoom is the one it was taken for.
  const anchor = useRef<(ZoomAnchor & { zoom: number }) | null>(null);
  const clearPreview = () => {
    const st = content.current?.style;
    if (st) st.transform = st.transformOrigin = st.willChange = "";
  };

  useEffect(() => {
    const root = scroller.current;
    const inner = content.current;
    if (!root || !inner) return;
    let pinch: Pinch | null = null;
    let gesturing = false;
    let wheelTimer = 0;

    const begin = (x: number, y: number): Pinch => {
      const c = inner.getBoundingClientRect();
      inner.style.transformOrigin = `${x - c.left}px ${y - c.top}px`;
      inner.style.willChange = "transform";
      return { factor: 1, base: 1, anchor: anchorAt(root, inner, x, y) };
    };
    const preview = (p: Pinch, factor: number) => {
      const z = zoomRef.current;
      p.factor = clampZoom(z * factor) / z;
      inner.style.transform = `scale(${p.factor})`;
    };
    const commit = () => {
      const p = pinch;
      if (!p) return;
      pinch = null;
      clearTimeout(wheelTimer);
      const z = zoomRef.current * p.factor; // preview keeps the factor within the limits
      if (Math.abs(z - zoomRef.current) < 0.001) return clearPreview();
      anchor.current = { ...p.anchor, zoom: z }; // the layout effect below removes the preview
      onZoomRef.current(z);
    };

    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey) return;
      e.preventDefault();
      if (gesturing) return;
      pinch ??= begin(e.clientX, e.clientY);
      const dy = Math.max(-50, Math.min(50, e.deltaMode === 1 ? e.deltaY * 16 : e.deltaY));
      preview(pinch, pinch.factor * Math.exp(-dy / 100));
      clearTimeout(wheelTimer);
      wheelTimer = window.setTimeout(commit, 150);
    };
    const onGestureStart = (ev: Event) => {
      const e = ev as GestureEvent;
      e.preventDefault();
      gesturing = true;
      pinch ??= begin(e.clientX, e.clientY);
      clearTimeout(wheelTimer);
      pinch.base = pinch.factor;
    };
    const onGestureChange = (ev: Event) => {
      const e = ev as GestureEvent;
      e.preventDefault();
      if (pinch) preview(pinch, pinch.base * e.scale);
    };
    const onGestureEnd = (ev: Event) => {
      ev.preventDefault();
      gesturing = false;
      commit();
    };

    root.addEventListener("wheel", onWheel, { passive: false });
    root.addEventListener("gesturestart", onGestureStart);
    root.addEventListener("gesturechange", onGestureChange);
    root.addEventListener("gestureend", onGestureEnd);
    return () => {
      clearTimeout(wheelTimer);
      clearPreview();
      root.removeEventListener("wheel", onWheel);
      root.removeEventListener("gesturestart", onGestureStart);
      root.removeEventListener("gesturechange", onGestureChange);
      root.removeEventListener("gestureend", onGestureEnd);
    };
  }, []);

  // Any other change of zoom (toolbar, fit width) keeps the point at the
  // centre of the view in place. Read before the pages resize: this render
  // is not on screen yet.
  const shownZoom = useRef(zoom);
  if (zoom !== shownZoom.current && anchor.current?.zoom !== zoom && scroller.current && content.current) {
    const r = scroller.current.getBoundingClientRect();
    if (r.width > 0) anchor.current = { ...anchorAt(scroller.current, content.current, r.left + r.width / 2, r.top + r.height / 2), zoom };
  }

  // After a zoom: drop the pinch preview and scroll so the anchored point is
  // back where it was (under the pointer, or at the centre).
  useLayoutEffect(() => {
    shownZoom.current = zoom;
    const a = anchor.current;
    const root = scroller.current;
    if (!a || !root) return;
    anchor.current = null;
    clearPreview();
    if (a.zoom !== zoom) return; // taken for a render that was dropped
    const el = root.querySelector<HTMLElement>(`[data-page="${a.page}"]`);
    if (!el) return;
    const b = el.getBoundingClientRect();
    const r = root.getBoundingClientRect();
    root.scrollLeft += b.left + a.fx * b.width - (r.left + a.px);
    root.scrollTop += b.top + a.fy * b.height - (r.top + a.py);
  }, [zoom]);

  // Hand tool: drag to scroll.
  const drag = useRef<{ x: number; y: number; left: number; top: number } | null>(null);
  const onMouseDown = (e: React.MouseEvent) => {
    if (tool !== "hand" || placement || annotating || !scroller.current) return;
    e.preventDefault();
    drag.current = { x: e.clientX, y: e.clientY, left: scroller.current.scrollLeft, top: scroller.current.scrollTop };
  };
  const onMouseMove = (e: React.MouseEvent) => {
    const d = drag.current;
    if (!d || !scroller.current) return;
    scroller.current.scrollLeft = d.left - (e.clientX - d.x);
    scroller.current.scrollTop = d.top - (e.clientY - d.y);
  };
  const endDrag = () => (drag.current = null);

  return (
    <div
      ref={scroller}
      onMouseDown={onMouseDown}
      onMouseMove={onMouseMove}
      onMouseUp={endDrag}
      onMouseLeave={endDrag}
      className={cx("scroll-thin min-w-0 flex-1 overflow-auto bg-canvas", tool === "hand" && !placement && !annotating && "cursor-grab active:cursor-grabbing")}
    >
      <div ref={content} className="flex min-w-fit flex-col items-center px-8 py-8" style={{ gap: GAP }}>
        {sizes.map((size, i) => (
          <Page
            key={i}
            pdf={pdf}
            pageNumber={i + 1}
            size={size}
            zoom={zoom}
            rotation={rotation}
            visible={near.has(i + 1)}
            selectable={annotating ? annotate!.tool === "highlight" : tool === "select"}
            highlight={highlight}
            marks={marksByPage.get(i + 1) ?? noMarks}
            onMark={onMark}
            placeMode={placement?.mode}
            fieldsOnly={!!placement?.fieldsOnly}
            onPlace={placement?.onPlace}
            onRemoveBox={placement?.onRemoveBox}
            onEditBox={placement?.onEditBox}
            fields={fieldsByPage.get(i + 1) ?? noFields}
            boxes={boxesByPage.get(i + 1) ?? noBoxes}
            diff={diffs?.get(i + 1)}
            annotate={annotate ?? undefined}
            pending={pendingByPage.get(i + 1) ?? noPending}
            existing={existingByPage.get(i + 1) ?? noExisting}
            selected={selectedOn(selectedAnnot, pendingByPage.get(i + 1), existingByPage.get(i + 1))}
            forms={showForms}
            design={placement || annotating ? null : (design ?? null)}
            spots={spotsByPage.get(i + 1) ?? noSpots}
          />
        ))}
      </div>
    </div>
  );
});

interface PageProps {
  pdf: PDFDocumentProxy;
  pageNumber: number;
  size: PageSize;
  zoom: number;
  rotation: number;
  visible: boolean;
  selectable: boolean;
  highlight: string;
  marks: SignatureMark[];
  onMark: (id: string) => void;
  /** Set while placing a signature. */
  placeMode?: Placement["mode"];
  fieldsOnly: boolean;
  onPlace?: (t: SignTarget) => void;
  onRemoveBox?: (id: string) => void;
  onEditBox?: (id: string) => void;
  fields: PlacementField[];
  boxes: PlacementBox[];
  diff?: PageDiff;
  annotate?: Annotate;
  pending: PendingAnnot[];
  existing: Annot[];
  selected: string | null;
  forms: Forms | null;
  design: FormDesign | null;
  spots: FormSpot[];
}

const Page = memo(function Page({ pdf, pageNumber, size, zoom, rotation, visible, selectable, highlight, marks, onMark, placeMode, fieldsOnly, onPlace, onRemoveBox, onEditBox, fields, boxes, diff, annotate, pending, existing, selected, forms, design, spots }: PageProps) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const text = useRef<HTMLDivElement>(null);
  const textDone = useRenderedPage(pdf, pageNumber, zoom, rotation, visible, canvas, text);

  useEffect(() => {
    if (text.current) highlightSpans(text.current, highlight);
  }, [highlight, textDone]);

  const box = rotated(size, rotation);
  return (
    <div
      data-page={pageNumber}
      className="relative shrink-0 bg-white shadow-[0_1px_3px_rgba(0,0,0,0.12),0_0_0_1px_rgba(0,0,0,0.04)] dark:shadow-[0_0_0_1px_rgba(255,255,255,0.06)]"
      style={{ width: box.width * zoom, height: box.height * zoom, ["--scale-factor" as string]: zoom, ["--total-scale-factor" as string]: zoom }}
    >
      {visible && <canvas ref={canvas} data-fill className="absolute inset-0 size-full" />}
      {visible && <div ref={text} className={cx("textLayer", !selectable && "pointer-events-none")} />}
      {visible && design && (
        <FormDesignLayer pdf={pdf} pageNumber={pageNumber} zoom={zoom} rotation={rotation} kind={design.kind} spots={spots} onBox={design.onBox} onRemove={design.onRemove} />
      )}
      {visible && forms && spots.length > 0 && <FormLayer pdf={pdf} pageNumber={pageNumber} zoom={zoom} rotation={rotation} spots={spots} forms={forms} />}
      {visible && marks.length > 0 && <Marks pdf={pdf} pageNumber={pageNumber} zoom={zoom} rotation={rotation} marks={marks} onMark={onMark} />}
      {visible && placeMode && onPlace && onRemoveBox && (
        <PlaceLayer pdf={pdf} pageNumber={pageNumber} zoom={zoom} rotation={rotation} mode={placeMode} fieldsOnly={fieldsOnly} fields={fields} boxes={boxes} onPlace={onPlace} onRemoveBox={onRemoveBox} onEditBox={onEditBox} />
      )}
      {visible && annotate && (annotate.active || pending.length > 0) && (
        <AnnotateLayer pdf={pdf} pageNumber={pageNumber} zoom={zoom} rotation={rotation} annotate={annotate} pending={pending} existing={existing} selected={selected} />
      )}
      {diff && <DiffLayer diff={diff} />}
    </div>
  );
});

/** Outlines the areas of a page that differ from the other revision. */
function DiffLayer({ diff }: { diff: PageDiff }) {
  const pct = (f: number) => `${f * 100}%`;
  return (
    <div className="pointer-events-none absolute inset-0 z-10">
      {diff.boxes.map((b, i) => (
        <div key={i} className="absolute rounded-xs border-2 border-invalid bg-invalid/10" style={{ left: pct(b.x), top: pct(b.y), width: pct(b.w), height: pct(b.h) }} />
      ))}
      {diff.note && <span className="absolute top-2 left-2 rounded bg-invalid px-1.5 py-0.5 text-[11px] font-medium text-white">{diff.note}</span>}
    </div>
  );
}

/** Smallest box a drag makes into a signature, in CSS pixels at the current zoom. */
const MIN_BOX = { width: 60, height: 20 };

/** Smallest box a drag makes into initials. */
const MIN_INITIALS = { width: 20, height: 12 };

/** How another signer's boxes look, placed and being dragged. */
const otherSigner = { placed: "border-fg-muted/60 bg-surface-2/70 text-fg-muted", drag: "border-dashed border-fg-muted bg-surface-2/60" };

/** How each placement tool's boxes look: the smallest a drag makes, a placed box, the box being dragged. */
const placeStyle: Record<Placement["mode"], { min: { width: number; height: number }; label: string; placed: string; drag: string }> = {
  me: { min: MIN_BOX, label: "", placed: "", drag: "border-accent bg-accent/10" },
  initials: { min: MIN_INITIALS, label: "Initials", placed: "border-accent/70 bg-accent/10 text-accent", drag: "border-accent bg-accent/10" },
  other: { min: MIN_BOX, label: "For another signer", ...otherSigner },
  otherInitials: { min: MIN_INITIALS, label: "Initials", ...otherSigner },
};

interface PlaceLayerProps {
  pdf: PDFDocumentProxy;
  pageNumber: number;
  zoom: number;
  rotation: number;
  mode: Placement["mode"];
  fieldsOnly: boolean;
  fields: PlacementField[];
  boxes: PlacementBox[];
  onPlace: (t: SignTarget) => void;
  onRemoveBox: (id: string) => void;
  onEditBox?: (id: string) => void;
}

/**
 * Placement layer: drag a box (for your signature or, in "other" mode, for
 * another signer), click an empty field to sign it, or remove a placed box.
 * With fieldsOnly, only the fields can be picked.
 */
function PlaceLayer({ pdf, pageNumber, zoom, rotation, mode, fieldsOnly, fields, boxes: placed, onPlace, onRemoveBox, onEditBox }: PlaceLayerProps) {
  const rects = useMemo(() => fields.map((f) => f.rect), [fields]);
  const boxes = useViewportRects(pdf, pageNumber, zoom, rotation, rects);
  const placedRects = useMemo(() => placed.map((b) => b.rect), [placed]);
  const placedBoxes = useViewportRects(pdf, pageNumber, zoom, rotation, placedRects);
  const drag = useDragBox((box) => {
    const { min } = placeStyle[mode];
    if (box.width < min.width || box.height < min.height) return;
    Promise.all([toPdfRect(pdf, pageNumber, zoom, rotation, box), pageRotation(pdf, pageNumber)]).then(([rect, rotate]) => onPlace({ page: pageNumber, rect, rotate }));
  }, !fieldsOnly);

  return (
    <div className={cx("absolute inset-0 z-20", !fieldsOnly && "cursor-crosshair")} {...drag.handlers}>
      {placedBoxes.map((b, i) => {
        const p = placed[i];
        if (!p) return null;
        const edit = p.kind === "other" ? onEditBox : undefined;
        return (
          <div
            key={p.id}
            style={b}
            onPointerDown={(e) => e.stopPropagation()}
            onClick={edit && (() => edit(p.id))}
            title={edit && "Options: name, initials, lock"}
            className={cx(
              "absolute flex items-center justify-center rounded-sm border-2 border-dashed text-center text-[11px] leading-tight font-medium",
              placeStyle[p.kind].placed,
              edit && "cursor-pointer hover:bg-surface-2",
            )}
          >
            {/* Clipped on its own: the remove badge sits over the box's corner. */}
            <span className="max-h-full overflow-hidden">{p.label ?? placeStyle[p.kind].label}</span>
            <RemoveBadge title="Remove this box" onClick={() => onRemoveBox(p.id)} />
          </div>
        );
      })}
      {boxes.map((b, i) => {
        const f = fields[i];
        if (!f || mode !== "me") return null;
        return (
          <button
            key={f.name}
            type="button"
            title={`Sign in the field “${f.label || f.name}”`}
            style={b}
            onPointerDown={(e) => e.stopPropagation()}
            onClick={() => pageRotation(pdf, pageNumber).then((rotate) => onPlace({ field: f.name, page: f.page, rect: f.rect, rotate }))}
            className="absolute flex cursor-pointer items-center justify-center rounded-sm border-2 border-dashed border-accent bg-accent/10 text-[11px] font-medium text-accent hover:bg-accent/20"
          >
            Sign here
          </button>
        );
      })}
      {drag.box && <div className={cx("pointer-events-none absolute rounded-sm border-2", placeStyle[mode].drag)} style={drag.box} />}
    </div>
  );
}

function Marks({ pdf, pageNumber, zoom, rotation, marks, onMark }: { pdf: PDFDocumentProxy; pageNumber: number; zoom: number; rotation: number; marks: SignatureMark[]; onMark: (id: string) => void }) {
  const rects = useMemo(() => marks.map((m) => m.rect), [marks]);
  const boxes = useViewportRects(pdf, pageNumber, zoom, rotation, rects);
  return (
    <>
      {boxes.map((b, i) => {
        const m = marks[i];
        if (!m) return null; // boxes lag one render behind a change of marks
        return (
          <button
            key={`${m.id}:${i}`}
            type="button"
            title={`${m.label}: show signature details`}
            onClick={() => onMark(m.id)}
            style={b}
            className={cx("absolute z-10 rounded-sm border-2 transition-colors", statusMark(m.status))}
          />
        );
      })}
    </>
  );
}
