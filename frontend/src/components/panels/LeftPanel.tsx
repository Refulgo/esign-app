import { useEffect, useRef, useState } from "react";
import type { Attachment, OutlineNode, PDFDocumentProxy, PageSize, SearchHit } from "../../pdf/pdf";
import { attachments, outline, searchDocument, useRenderedPage } from "../../pdf/pdf";
import { formatBytes } from "../../format";
import { Button, IconButton, cx } from "../ui/Button";
import { ChevronDown, Download, Files, Paperclip, Search } from "../ui/icons";
import { EmptyState, PanelHeader } from "../Rail";
import { useNearSet } from "../useNearSet";

export type LeftTab = "pages" | "search" | "outline" | "attachments";

const titles: Record<LeftTab, string> = {
  pages: "Pages",
  search: "Search",
  outline: "Outline",
  attachments: "Attachments",
};

interface Props {
  tab: LeftTab;
  pdf: PDFDocumentProxy;
  sizes: PageSize[];
  page: number;
  onGoTo: (p: number) => void;
  query: string;
  onQuery: (q: string) => void;
  onSaveAttachment: (a: Attachment) => void;
  /** Opens page organizing (reorder, rotate, delete, insert, split). */
  onOrganize: () => void;
  /** Why the pages may not be changed (a signed document), when they may not. */
  organizeDisabled: string | null;
}

export function LeftPanel({ tab, pdf, sizes, page, onGoTo, query, onQuery, onSaveAttachment, onOrganize, organizeDisabled }: Props) {
  return (
    <aside className="flex w-60 shrink-0 flex-col border-r border-line">
      <PanelHeader title={titles[tab]} />
      {tab === "pages" && (
        <div className="px-4 pb-3">
          <Button size="sm" className="w-full" disabled={!!organizeDisabled} title={organizeDisabled ?? "Reorder, rotate, delete, insert or split pages"} onClick={onOrganize}>
            <Files className="size-3.5" />
            Organize pages
          </Button>
          {organizeDisabled && <p className="mt-1.5 text-[11px] text-fg-muted">{organizeDisabled}</p>}
        </div>
      )}
      {tab === "pages" && <Thumbnails pdf={pdf} sizes={sizes} page={page} onGoTo={onGoTo} />}
      {tab === "search" && <SearchPanel pdf={pdf} query={query} onQuery={onQuery} onGoTo={onGoTo} />}
      {tab === "outline" && <OutlinePanel pdf={pdf} onGoTo={onGoTo} />}
      {tab === "attachments" && <AttachmentsPanel pdf={pdf} onSave={onSaveAttachment} />}
    </aside>
  );
}

// ---- Thumbnails ---------------------------------------------------------------

const THUMB_W = 92;

function Thumbnails({ pdf, sizes, page, onGoTo }: { pdf: PDFDocumentProxy; sizes: PageSize[]; page: number; onGoTo: (p: number) => void }) {
  const root = useRef<HTMLDivElement>(null);
  const near = useNearSet(root, "thumb", "50% 0px", [sizes]);

  useEffect(() => {
    root.current?.querySelector(`[data-thumb="${page}"]`)?.scrollIntoView({ block: "nearest" });
  }, [page]);

  return (
    <div ref={root} className="scroll-thin min-h-0 flex-1 overflow-y-auto">
      <div className="grid grid-cols-2 gap-x-3 gap-y-4 px-4 pb-4">
        {sizes.map((s, i) => {
          const p = i + 1;
          return (
            <button key={p} type="button" data-thumb={p} onClick={() => onGoTo(p)} className="group flex flex-col items-center gap-1.5">
              <span
                className={cx(
                  "relative block overflow-hidden rounded-sm bg-white ring-1 transition-shadow",
                  p === page ? "ring-2 ring-accent" : "ring-line group-hover:ring-fg-muted/40",
                )}
                style={{ width: THUMB_W, height: Math.round((THUMB_W * s.height) / s.width) }}
              >
                {near.has(p) && <ThumbCanvas pdf={pdf} page={p} scale={THUMB_W / s.width} />}
              </span>
              <span className={cx("text-[11px]", p === page ? "font-medium text-accent" : "text-fg-muted")}>{p}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function ThumbCanvas({ pdf, page, scale }: { pdf: PDFDocumentProxy; page: number; scale: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useRenderedPage(pdf, page, scale, 0, true, ref);
  return <canvas ref={ref} className="block" />;
}

// ---- Search -------------------------------------------------------------------

function SearchPanel({ pdf, query, onQuery, onGoTo }: { pdf: PDFDocumentProxy; query: string; onQuery: (q: string) => void; onGoTo: (p: number) => void }) {
  const [hits, setHits] = useState<SearchHit[] | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (query.trim().length < 2) {
      setHits(null);
      return;
    }
    let live = true;
    setBusy(true);
    const t = setTimeout(() => {
      searchDocument(pdf, query).then((h) => {
        if (!live) return;
        setHits(h);
        setBusy(false);
      });
    }, 200);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [pdf, query]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="px-3 pb-2">
        <label className="flex h-9 items-center gap-2 rounded-xl bg-surface-2 px-3 text-fg-muted focus-within:ring-2 focus-within:ring-accent/40">
          <Search className="size-4" />
          <input
            autoFocus
            type="search"
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            placeholder="Search in document"
            className="min-w-0 flex-1 bg-transparent text-[13px] text-fg outline-none placeholder:text-fg-muted"
          />
        </label>
        {hits && (
          <p className="mt-2 px-1 text-xs text-fg-muted">
            {busy ? "Searching…" : hits.length === 0 ? "No matches" : `${hits.length}${hits.length >= 200 ? "+" : ""} matches`}
          </p>
        )}
      </div>
      <ul className="scroll-thin min-h-0 flex-1 overflow-y-auto px-2 pb-4">
        {hits?.map((h, i) => (
          <li key={i}>
            <button type="button" onClick={() => onGoTo(h.page)} className="w-full rounded-lg px-2.5 py-1.5 text-left hover:bg-surface-2">
              <span className="block text-[11px] text-fg-muted">Page {h.page}</span>
              <span className="line-clamp-2 text-xs">
                {h.snippet.before}
                <mark className="rounded-sm bg-accent/20 px-0.5 text-fg">{h.snippet.match}</mark>
                {h.snippet.after}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ---- Outline ------------------------------------------------------------------

function OutlinePanel({ pdf, onGoTo }: { pdf: PDFDocumentProxy; onGoTo: (p: number) => void }) {
  const [nodes, setNodes] = useState<OutlineNode[] | null>(null);
  useEffect(() => {
    outline(pdf).then(setNodes, () => setNodes([]));
  }, [pdf]);

  if (nodes === null) return <Empty text="Loading…" />;
  if (nodes.length === 0) return <Empty text="This document has no outline." />;
  return (
    <ul className="scroll-thin min-h-0 flex-1 overflow-y-auto px-2 pb-4">
      {nodes.map((n, i) => (
        <OutlineItem key={i} node={n} depth={0} onGoTo={onGoTo} />
      ))}
    </ul>
  );
}

function OutlineItem({ node, depth, onGoTo }: { node: OutlineNode; depth: number; onGoTo: (p: number) => void }) {
  const [open, setOpen] = useState(depth === 0);
  const hasKids = node.children.length > 0;
  return (
    <li>
      <div className="flex items-center rounded-lg hover:bg-surface-2" style={{ paddingLeft: depth * 12 }}>
        <button
          type="button"
          onClick={() => setOpen(!open)}
          className={cx("inline-flex size-6 shrink-0 items-center justify-center text-fg-muted", !hasKids && "invisible")}
          aria-label={open ? "Collapse" : "Expand"}
        >
          <ChevronDown className={cx("size-3.5 transition-transform", !open && "-rotate-90")} />
        </button>
        <button type="button" onClick={() => node.page && onGoTo(node.page)} className="flex min-w-0 flex-1 items-center gap-2 py-1.5 pr-2.5 text-left">
          <span className="min-w-0 flex-1 truncate">{node.title}</span>
          {node.page && <span className="text-xs text-fg-muted tabular-nums">{node.page}</span>}
        </button>
      </div>
      {hasKids && open && (
        <ul>
          {node.children.map((c, i) => (
            <OutlineItem key={i} node={c} depth={depth + 1} onGoTo={onGoTo} />
          ))}
        </ul>
      )}
    </li>
  );
}

// ---- Attachments --------------------------------------------------------------

function AttachmentsPanel({ pdf, onSave }: { pdf: PDFDocumentProxy; onSave: (a: Attachment) => void }) {
  const [items, setItems] = useState<Attachment[] | null>(null);
  useEffect(() => {
    attachments(pdf).then(setItems, () => setItems([]));
  }, [pdf]);

  if (items === null) return <Empty text="Loading…" />;
  if (items.length === 0) return <EmptyState icon={<Paperclip className="size-4" />} title="No attachments" detail="Files embedded in the PDF appear here." />;
  return (
    <ul className="scroll-thin min-h-0 flex-1 space-y-1 overflow-y-auto px-2 pb-4">
      {items.map((a, i) => (
        <li key={i} className="flex items-center gap-2 rounded-lg px-2.5 py-2 hover:bg-surface-2">
          <span className="text-fg-muted">
            <Paperclip className="size-4" />
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate">{a.name}</span>
            <span className="block text-xs text-fg-muted">{formatBytes(a.content.length)}</span>
          </span>
          <IconButton label="Save" tone="onMuted" onClick={() => onSave(a)}>
            <Download className="size-4" />
          </IconButton>
        </li>
      ))}
    </ul>
  );
}

function Empty({ text }: { text: string }) {
  return <p className="px-5 pt-6 text-center text-xs text-fg-muted">{text}</p>;
}
