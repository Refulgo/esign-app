import { useCallback, useEffect, useRef, useState } from "react";
import { revisionLabel, type DocumentMeta } from "../api";
import type { Revision, Signature } from "../types";
import { pagePixels, releasePdf, usePageSizes, usePdf, type PDFDocumentProxy } from "../pdf/pdf";
import { diffPixels, wholePage, type PageDiff } from "../pdf/diff";
import { formatDateTime } from "../format";
import { PageView, type PageViewHandle } from "../components/PageView";
import { MAX_ZOOM, MIN_ZOOM, zoomIn, zoomOut } from "../components/zoom";
import { Pill, PillDivider } from "../components/Rail";
import { IconButton, cx } from "../components/ui/Button";
import { useEscape } from "../components/ui/Dialog";
import { Loader, Minus, Plus, X } from "../components/ui/icons";

interface Props {
  meta: DocumentMeta;
  /** The file's revisions (Go's pdfsig.History); any but the last can be compared with the current file. */
  revisions: Revision[];
  signatures: Signature[];
  /** The revision shown first. */
  initial: number;
  onClose: () => void;
}

/** Width the pages are rendered at for comparing, in px: enough for text-sized changes, cheap enough for long documents. */
const DIFF_WIDTH = 700;

/**
 * Shows an earlier revision of a document (Go serves the file up to where
 * it ends: the original, or the document as a signer signed it) next to the
 * current one, both scrolled together, with the areas that differ outlined
 * on both sides.
 */
export function CompareView({ meta, revisions, signatures, initial, onClose }: Props) {
  const earlier = revisions.slice(0, -1);
  const [number, setNumber] = useState(initial);
  const rev = earlier.find((r) => r.number === number) ?? earlier[0];
  const sig = rev?.signature ? signatures.find((s) => s.fieldName === rev.signature) : undefined;
  const { pdf: signed, error } = usePdf(meta.id, 0, rev?.end ?? 0);
  // The file itself, not the viewer's display copy: its ✓ in legacy
  // appearances is not a change.
  const { pdf: current } = usePdf(meta.id, 0, -1);
  // Release what was loaded for comparing once the view closes (usePdf
  // only releases a document another replaces).
  const loaded = useRef({ signed, current });
  loaded.current = { signed, current };
  useEffect(
    () => () => {
      releasePdf(loaded.current.signed);
      releasePdf(loaded.current.current);
    },
    [meta.id],
  );
  const leftSizes = usePageSizes(signed);
  const rightSizes = usePageSizes(current);
  const [zoom, setZoom] = useState(1);
  const left = useRef<PageViewHandle>(null);
  const right = useRef<PageViewHandle>(null);
  const diff = usePageDiffs(signed, current);

  useEscape(onClose);

  // Keep the views in step: the same page, at the same place within it.
  useEffect(() => {
    const a = left.current?.scroller();
    const b = right.current?.scroller();
    if (!a || !b) return;
    // The view the user scrolls leads until the other has followed; one
    // update a frame (finding the page reads the layout).
    let leader: HTMLElement | null = null;
    let frame = 0;
    const follow = (from: HTMLElement, to: HTMLElement) => () => {
      if (leader === to) return; // the echo of our own scroll
      leader = from;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const pos = position(from);
        if (pos) {
          const el = to.querySelector<HTMLElement>(`[data-page="${pos.page}"]`);
          if (el) to.scrollTop = el.offsetTop + pos.within * el.offsetHeight - pos.offset;
          to.scrollLeft = from.scrollLeft;
        }
        requestAnimationFrame(() => (leader = null));
      });
    };
    const ab = follow(a, b);
    const ba = follow(b, a);
    a.addEventListener("scroll", ab, { passive: true });
    b.addEventListener("scroll", ba, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      a.removeEventListener("scroll", ab);
      b.removeEventListener("scroll", ba);
    };
  }, [signed, current, leftSizes.length, rightSizes.length]);

  const goTo = (page: number) => {
    left.current?.scrollToPage(page);
    right.current?.scrollToPage(page);
  };
  const noop = useCallback(() => {}, []);
  const changedPages = diff.changed;

  return (
    <div className="absolute inset-0 z-30 flex flex-col bg-surface">
      <header className="flex items-center gap-3 border-b border-line px-4 py-2.5">
        <div className="min-w-0">
          <p className="font-medium">Compare versions</p>
          <p className="truncate text-xs text-fg-muted">{meta.name}</p>
        </div>
        <select
          value={rev?.number}
          onChange={(e) => setNumber(Number(e.target.value))}
          aria-label="Version to compare with the current document"
          className="ml-2 h-8 max-w-72 rounded-lg border border-line bg-bg px-2 text-xs outline-none focus:border-accent"
        >
          {earlier.map((r) => (
            <option key={r.number} value={r.number}>
              {versionName(r, signatures)}
            </option>
          ))}
        </select>
        <span className="flex min-w-0 items-center gap-1.5 text-xs text-fg-muted">
          {diff.done ? (
            changedPages.length === 0 ? (
              "No visual differences"
            ) : (
              <>
                Differences on page{changedPages.length > 1 ? "s" : ""}
                {changedPages.slice(0, 12).map((p) => (
                  <button key={p} type="button" onClick={() => goTo(p)} className="rounded bg-invalid/10 px-1.5 font-medium text-invalid hover:bg-invalid/20">
                    {p}
                  </button>
                ))}
                {changedPages.length > 12 && "…"}
              </>
            )
          ) : (
            <>
              <Loader className="size-3.5 animate-spin" />
              Comparing pages… {diff.compared} of {diff.total || "?"}
            </>
          )}
        </span>
        <div className="flex-1" />
        <Pill>
          <IconButton label="Zoom out" tone="onMuted" disabled={zoom <= MIN_ZOOM} onClick={() => setZoom(zoomOut)}>
            <Minus className="size-4" />
          </IconButton>
          <span className="w-11 text-center text-xs tabular-nums">{Math.round(zoom * 100)}%</span>
          <IconButton label="Zoom in" tone="onMuted" disabled={zoom >= MAX_ZOOM} onClick={() => setZoom(zoomIn)}>
            <Plus className="size-4" />
          </IconButton>
          <PillDivider />
          <IconButton label="Close (Esc)" tone="onMuted" onClick={onClose}>
            <X className="size-4" />
          </IconButton>
        </Pill>
      </header>

      <div className="flex min-h-0 flex-1">
        <Side
          title={sig ? `As signed by ${sig.signerName} (${rev.label})` : rev ? versionName(rev, signatures) : "Earlier version"}
          detail={sig?.signedAt ? formatDateTime(sig.signedAt) : rev?.number === 1 ? "The document before any change" : "An unsigned update to the file"}
        >
          {error ? (
            <p className="m-auto text-xs text-invalid">This version could not be opened: {error}</p>
          ) : signed && leftSizes.length > 0 ? (
            <PageView ref={left} pdf={signed} sizes={leftSizes} zoom={zoom} rotation={0} tool="select" highlight="" marks={noMarks} onMark={noop} onCurrentPage={noop} onZoom={setZoom} diffs={diff.left} />
          ) : (
            <Loader className="m-auto size-5 animate-spin text-fg-muted" />
          )}
        </Side>
        <Side title="Current document" detail={`${revisions[revisions.length - 1]?.label ?? "Latest version"} · with every change since`} border>
          {current && rightSizes.length > 0 && (
            <PageView ref={right} pdf={current} sizes={rightSizes} zoom={zoom} rotation={0} tool="select" highlight="" marks={noMarks} onMark={noop} onCurrentPage={noop} onZoom={setZoom} diffs={diff.right} />
          )}
        </Side>
        {sig && (sig.changes ?? []).length > 0 && (
          <aside className="scroll-thin w-64 shrink-0 overflow-y-auto border-l border-line p-3">
            <p className="mb-2 text-xs font-medium text-fg-muted">Changes after this signature</p>
            <ul className="space-y-1.5">
              {sig.changes.map((c, i) => (
                <li key={i}>
                  <button
                    type="button"
                    disabled={!c.page}
                    onClick={() => c.page && goTo(c.page)}
                    className="w-full rounded-lg bg-surface-2 px-2.5 py-2 text-left text-xs enabled:hover:bg-fg/5"
                  >
                    <span className={cx("block font-medium", c.forbidden ? "text-invalid" : !c.allowed ? "text-warning" : "text-fg")}>{c.label}</span>
                    <span className="text-fg-muted">
                      {revisionLabel(revisions, c.revision)}
                      {c.page ? ` · Page ${c.page}` : ""} · {c.forbidden ? "not permitted" : c.allowed ? "allowed" : "not allowed"}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </aside>
        )}
      </div>
    </div>
  );
}

const noMarks: never[] = [];

/** "Original", "Rev. 2 · signed by Ana Pop", "Update after Rev. 1". */
function versionName(r: Revision, signatures: Signature[]): string {
  const signer = r.signature ? signatures.find((s) => s.fieldName === r.signature)?.signerName : undefined;
  return signer ? `${r.label} · signed by ${signer}` : r.label;
}

function Side({ title, detail, border, children }: { title: string; detail?: string; border?: boolean; children: React.ReactNode }) {
  return (
    <section className={cx("flex min-w-0 flex-1 flex-col", border && "border-l border-line")}>
      <div className="border-b border-line px-4 py-1.5">
        <p className="truncate text-xs font-medium">{title}</p>
        {detail && <p className="truncate text-[11px] text-fg-muted">{detail}</p>}
      </div>
      <div className="flex min-h-0 flex-1">{children}</div>
    </section>
  );
}

/** Where a view is scrolled to: the page at its top edge, how far into it, and the page's offset from the edge. */
function position(scroller: HTMLElement): { page: number; within: number; offset: number } | null {
  const top = scroller.scrollTop;
  for (const el of scroller.querySelectorAll<HTMLElement>("[data-page]")) {
    if (el.offsetTop + el.offsetHeight >= top) {
      const within = Math.max(0, Math.min(1, (top - el.offsetTop) / el.offsetHeight));
      return { page: Number(el.dataset.page), within, offset: top < el.offsetTop ? el.offsetTop - top : 0 };
    }
  }
  return null;
}

interface Diffs {
  /** Pages compared so far, of `total`. */
  compared: number;
  /** Pages that differ. */
  changed: number[];
  /** The boxes each side shows, by page (an added page only on the right, a removed one only on the left). */
  left: Map<number, PageDiff>;
  right: Map<number, PageDiff>;
}

const noDiffs = (): Diffs => ({ compared: 0, changed: [], left: new Map(), right: new Map() });

/**
 * Compares the two documents page by page (same page numbers) in the
 * background, both sides of a page at once, publishing the results once a
 * frame rather than once a page.
 */
function usePageDiffs(a?: PDFDocumentProxy, b?: PDFDocumentProxy) {
  const [diffs, setDiffs] = useState<Diffs>(noDiffs);
  const total = a && b ? Math.max(a.numPages, b.numPages) : 0;
  useEffect(() => {
    setDiffs(noDiffs());
    if (!a || !b) return;
    let live = true;
    const acc = noDiffs();
    let frame = 0;
    const publish = () => {
      frame = 0;
      if (live) setDiffs({ compared: acc.compared, changed: [...acc.changed], left: new Map(acc.left), right: new Map(acc.right) });
    };
    (async () => {
      for (let p = 1; p <= total && live; p++) {
        let d: PageDiff = { boxes: [] }; // a page that cannot be rendered is left unmarked
        if (p > a.numPages) d = wholePage("Page added");
        else if (p > b.numPages) d = wholePage("Page removed");
        else {
          try {
            const [pa, pb] = await Promise.all([pagePixels(a, p, DIFF_WIDTH), pagePixels(b, p, DIFF_WIDTH)]);
            d = diffPixels(pa, pb);
          } catch {}
        }
        acc.compared = p;
        if (d.boxes.length > 0) {
          acc.changed.push(p);
          if (p <= a.numPages) acc.left.set(p, d);
          if (p <= b.numPages) acc.right.set(p, d);
        }
        frame ||= requestAnimationFrame(publish);
      }
    })();
    return () => {
      live = false;
      cancelAnimationFrame(frame);
    };
  }, [a, b, total]);
  return { ...diffs, total, done: total > 0 && diffs.compared >= total };
}
