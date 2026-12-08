import { useEffect, useMemo, useRef, useState, type DragEvent, type MouseEvent } from "react";
import { pageTools, type DocumentMeta, type PageItem } from "../api";
import { loadPdf, releasePdf, useRenderedPage, type PDFDocumentProxy } from "../pdf/pdf";
import { errorMessage, fileName } from "../format";
import { Pill, PillDivider } from "../components/Rail";
import { Button, IconButton, cx } from "../components/ui/Button";
import { Dialog, dialogOpen, typingIn, useEscape } from "../components/ui/Dialog";
import { useNearSet } from "../components/useNearSet";
import { Copy, FilePlus, Loader, RotateCcw, RotateCw, Scissors, Trash, Undo, X } from "../components/ui/icons";

interface Props {
  meta: DocumentMeta;
  pdf: PDFDocumentProxy;
  onClose: () => void;
  onOpened: (meta: DocumentMeta) => void;
  onError: (message: string) => void;
  /** Opens the split dialog for the document (as it is saved). */
  onSplit: () => void;
}

/** A page of the new document: page `page` (from 0) of document `docId`, turned by `rotate` more. */
interface Item extends PageItem {
  key: number;
}

/** A document whose pages were inserted (registered in Go without a tab). */
interface Source {
  meta: DocumentMeta;
  pdf: PDFDocumentProxy;
}

const CARD = 148; // thumbnail box, px

/**
 * Organizes a document's pages: reorder by dragging, rotate, duplicate,
 * delete, insert pages of other PDFs, extract some to a new file; Apply
 * makes the result the document's unsaved state (Go's pages.Organize),
 * written into the file with ⌘S.
 */
export function OrganizeView({ meta, pdf, onClose, onOpened, onError, onSplit }: Props) {
  const nextKey = useRef(0);
  const initial = useMemo(() => Array.from({ length: pdf.numPages }, (_, i): Item => ({ key: nextKey.current++, docId: meta.id, page: i, rotate: 0 })), [pdf, meta.id]);
  const [items, setItems] = useState<Item[]>(initial);
  const [history, setHistory] = useState<Item[][]>([]);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const anchor = useRef<number | null>(null);
  const [sources, setSources] = useState<Map<string, Source>>(new Map());
  const [busy, setBusy] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);
  const [drop, setDrop] = useState<number | null>(null); // insertion index while dragging
  const dragging = useRef<number[] | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const near = useNearSet(root, "card", "50% 0px", [items.length]);

  const changed = useMemo(
    () => items.length !== initial.length || items.some((it, i) => it.docId !== meta.id || it.page !== i || it.rotate % 360 !== 0),
    [items, initial, meta.id],
  );

  // Inserted documents are released when the view closes.
  const sourcesRef = useRef(sources);
  sourcesRef.current = sources;
  useEffect(
    () => () => {
      for (const [id, src] of sourcesRef.current) {
        releasePdf(src.pdf);
        pageTools.releaseSource(id);
      }
    },
    [],
  );

  const pdfOf = (docId: string) => (docId === meta.id ? pdf : sources.get(docId)?.pdf);
  const nameOf = (docId: string) => (docId === meta.id ? null : (sources.get(docId)?.meta.name ?? ""));

  const change = (next: (cur: Item[]) => Item[]) => {
    const n = next(items);
    if (n === items) return;
    setHistory((h) => [...h.slice(-49), items]);
    setItems(n);
  };
  const undo = () => {
    const prev = history[history.length - 1];
    if (!prev) return;
    setHistory((h) => h.slice(0, -1));
    setItems(prev);
    setSelected(new Set());
  };

  const sel = items.filter((it) => selected.has(it.key));
  const rotate = (deg: number) => change((cur) => cur.map((it) => (selected.has(it.key) ? { ...it, rotate: (it.rotate + deg + 360) % 360 } : it)));
  const remove = () => {
    change((cur) => cur.filter((it) => !selected.has(it.key)));
    setSelected(new Set());
  };
  const duplicate = () => {
    const copies = new Set<number>();
    change((cur) =>
      cur.flatMap((it) => {
        if (!selected.has(it.key)) return [it];
        const copy = { ...it, key: nextKey.current++ };
        copies.add(copy.key);
        return [it, copy];
      }),
    );
    setSelected(copies);
  };

  const insert = async () => {
    try {
      const paths = await pageTools.chooseDocuments("Choose Documents to Insert");
      if (!paths.length) return;
      setBusy(true);
      const added: Item[] = [];
      const next = new Map(sources);
      for (const path of paths) {
        const m = await pageTools.addSource(path).catch((e) => void onError(`${fileName(path)}: ${errorMessage(e)}`));
        if (!m) continue;
        // Under its own URL (?file): releasing it never closes a tab's copy.
        const doc = m.id === meta.id ? pdf : (next.get(m.id)?.pdf ?? (await loadPdf(m.id, 0, -1)));
        if (m.id !== meta.id && !next.has(m.id)) next.set(m.id, { meta: m, pdf: doc });
        for (let i = 0; i < doc.numPages; i++) added.push({ key: nextKey.current++, docId: m.id, page: i, rotate: 0 });
      }
      setSources(next);
      if (added.length) {
        // After the last page selected, else at the end.
        const after = items.reduce((last, it, i) => (selected.has(it.key) ? i : last), -1);
        change((cur) => {
          const at = after < 0 ? cur.length : after + 1;
          return [...cur.slice(0, at), ...added, ...cur.slice(at)];
        });
        setSelected(new Set(added.map((a) => a.key)));
      }
    } catch (e) {
      onError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  // Applying keeps the pages in memory as the document's unsaved state
  // (⌘S writes them into the file); extracting writes a new file.
  const save = async (extract: boolean) => {
    const pages = (extract ? sel : items).map(({ docId, page, rotate }) => ({ docId, page, rotate }));
    if (!pages.length) return;
    try {
      const out = extract ? await pageTools.chooseOutput(meta.id) : "";
      if (extract && !out) return;
      setBusy(true);
      if (extract) {
        const res = await pageTools.extract(meta.id, pages, out);
        if (res.error) onError(res.error.message);
        else if (res.doc) onOpened(res.doc);
      } else {
        const err = await pageTools.organize(meta.id, pages);
        if (err) onError(err.message);
        else onClose();
      }
    } catch (e) {
      onError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const close = () => (changed ? setConfirmClose(true) : onClose());
  useEscape(close, !busy);

  // Delete, ⌘A, ⌘Z.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (dialogOpen() || typingIn(e) || busy) return;
      if ((e.key === "Delete" || e.key === "Backspace") && selected.size > 0) {
        e.preventDefault();
        remove();
      } else if (e.metaKey && e.key.toLowerCase() === "a") {
        e.preventDefault();
        setSelected(new Set(items.map((it) => it.key)));
      } else if (e.metaKey && e.key.toLowerCase() === "z") {
        e.preventDefault();
        undo();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const click = (e: MouseEvent, index: number, key: number) => {
    if (e.shiftKey && anchor.current !== null) {
      const a = items.findIndex((it) => it.key === anchor.current);
      const [from, to] = a < index ? [a, index] : [index, a];
      setSelected(new Set(items.slice(from, to + 1).map((it) => it.key)));
      return;
    }
    anchor.current = key;
    if (e.metaKey) {
      setSelected((cur) => {
        const next = new Set(cur);
        if (next.has(key)) next.delete(key);
        else next.add(key);
        return next;
      });
    } else setSelected(new Set([key]));
  };

  // Dragging moves the card, or every selected card when it is one of them.
  const dragStart = (e: DragEvent, key: number) => {
    dragging.current = selected.has(key) ? items.filter((it) => selected.has(it.key)).map((it) => it.key) : [key];
    if (!selected.has(key)) setSelected(new Set([key]));
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", "pages");
  };
  const dragOver = (e: DragEvent, index: number) => {
    if (!dragging.current) return;
    e.preventDefault();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setDrop(e.clientX < r.left + r.width / 2 ? index : index + 1);
  };
  const dropHere = (e: DragEvent) => {
    e.preventDefault();
    const keys = dragging.current;
    dragging.current = null;
    const at = drop;
    setDrop(null);
    if (!keys || at === null) return;
    change((cur) => {
      const moving = cur.filter((it) => keys.includes(it.key));
      const before = cur.slice(0, at).filter((it) => !keys.includes(it.key));
      const after = cur.slice(at).filter((it) => !keys.includes(it.key));
      const next = [...before, ...moving, ...after];
      return next.every((it, i) => it === cur[i]) ? cur : next;
    });
  };

  return (
    <div className="absolute inset-0 z-30 flex flex-col bg-surface">
      <header className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2.5">
        <div className="min-w-0">
          <p className="font-medium">Organize pages</p>
          <p className="truncate text-xs text-fg-muted">
            {meta.name} · {items.length} page{items.length === 1 ? "" : "s"}
            {selected.size > 0 && ` · ${selected.size} selected`}
          </p>
        </div>
        <div className="flex-1" />
        <Pill>
          <IconButton tone="onMuted" label="Rotate left" disabled={!selected.size || busy} onClick={() => rotate(-90)}>
            <RotateCcw />
          </IconButton>
          <IconButton tone="onMuted" label="Rotate right" disabled={!selected.size || busy} onClick={() => rotate(90)}>
            <RotateCw />
          </IconButton>
          <IconButton tone="onMuted" label="Duplicate" disabled={!selected.size || busy} onClick={duplicate}>
            <Copy />
          </IconButton>
          <IconButton tone="onMuted" label="Delete (⌫)" disabled={!selected.size || selected.size === items.length || busy} onClick={remove}>
            <Trash />
          </IconButton>
          <PillDivider />
          <IconButton tone="onMuted" label="Insert pages from other PDFs (after the selection)" disabled={busy} onClick={insert}>
            <FilePlus />
          </IconButton>
          <IconButton tone="onMuted" label="Undo (⌘Z)" disabled={!history.length || busy} onClick={undo}>
            <Undo />
          </IconButton>
          <PillDivider />
          <IconButton tone="onMuted" label={changed ? "Split: apply the changes first, then split" : "Split into several files…"} disabled={changed || busy} onClick={onSplit}>
            <Scissors />
          </IconButton>
        </Pill>
        <Button size="sm" disabled={!selected.size || busy} onClick={() => save(true)}>
          Extract selected…
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={close}>
          Cancel
        </Button>
        <Button size="sm" variant="primary" disabled={!changed || busy || !items.length} onClick={() => save(false)}>
          {busy && <Loader className="size-3.5 animate-spin" />}
          Apply
        </Button>
        <IconButton label="Close (Esc)" onClick={close} disabled={busy}>
          <X />
        </IconButton>
      </header>

      <div
        ref={root}
        className="scroll-thin min-h-0 flex-1 overflow-y-auto"
        onClick={(e) => e.target === e.currentTarget && setSelected(new Set())}
        onDragOver={(e) => dragging.current && e.preventDefault()}
        onDrop={dropHere}
        onDragEnd={() => {
          dragging.current = null;
          setDrop(null);
        }}
      >
        <div className="grid grid-cols-[repeat(auto-fill,minmax(172px,1fr))] gap-x-4 gap-y-6 p-6" onClick={(e) => e.target === e.currentTarget && setSelected(new Set())}>
          {items.map((it, i) => {
            const doc = pdfOf(it.docId);
            const from = nameOf(it.docId);
            return (
              <div
                key={it.key}
                data-card={i}
                draggable={!busy}
                onDragStart={(e) => dragStart(e, it.key)}
                onDragOver={(e) => dragOver(e, i)}
                onClick={(e) => click(e, i, it.key)}
                className="relative flex cursor-default flex-col items-center gap-1.5 select-none"
              >
                {drop === i && <span className="absolute top-0 -left-2.5 h-[calc(100%-1.5rem)] w-1 rounded-full bg-accent" />}
                {drop === i + 1 && i === items.length - 1 && <span className="absolute top-0 -right-2.5 h-[calc(100%-1.5rem)] w-1 rounded-full bg-accent" />}
                <span
                  className={cx(
                    "flex items-center justify-center rounded-lg p-1.5 transition-colors",
                    selected.has(it.key) ? "bg-accent/12 ring-2 ring-accent" : "hover:bg-fg/5",
                  )}
                  style={{ width: CARD + 12, height: CARD + 12 }}
                >
                  {doc && near.has(i) && <Thumb pdf={doc} page={it.page + 1} rotate={it.rotate} />}
                </span>
                <span className={cx("max-w-full truncate text-[11px]", selected.has(it.key) ? "font-medium text-accent" : "text-fg-muted")}>
                  {i + 1}
                  {from !== null && <span className="text-fg-muted"> · {from} p. {it.page + 1}</span>}
                </span>
              </div>
            );
          })}
        </div>
      </div>
      <p className="border-t border-line px-4 py-1.5 text-center text-[11px] text-fg-muted">
        Drag pages to reorder. Click to select, ⌘-click or ⇧-click for several. Apply keeps the changes until you save the document (⌘S).
      </p>

      <Dialog
        open={confirmClose}
        onClose={() => setConfirmClose(false)}
        title="Discard the page changes?"
        subtitle="They are kept only when applied."
        className="max-w-md"
        footer={
          <>
            <div className="flex-1" />
            <Button size="sm" variant="ghost" onClick={() => setConfirmClose(false)}>
              Keep editing
            </Button>
            <Button size="sm" variant="primary" onClick={onClose}>
              Discard
            </Button>
          </>
        }
      >
        <p className="px-5 py-4 text-[13px] text-fg-muted">The document stays as it was before you opened Organize pages.</p>
      </Dialog>
    </div>
  );
}

/** A page fitted in the card, turned by `rotate` more than it is shown. */
function Thumb({ pdf, page, rotate }: { pdf: PDFDocumentProxy; page: number; rotate: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const [scale, setScale] = useState(0);
  useEffect(() => {
    let live = true;
    pdf.getPage(page).then((p) => {
      const vp = p.getViewport({ scale: 1, rotation: (p.rotate + rotate) % 360 });
      if (live) setScale(Math.min(CARD / vp.width, CARD / vp.height));
    });
    return () => {
      live = false;
    };
  }, [pdf, page, rotate]);
  useRenderedPage(pdf, page, scale, rotate, scale > 0, ref);
  return <canvas ref={ref} className="block rounded-sm bg-white shadow-sm ring-1 ring-line" />;
}
