import { useEffect, useRef } from "react";
import { formatDateTime } from "../../format";
import { Button, IconButton, cx } from "../ui/Button";
import { MessageSquare, Trash } from "../ui/icons";
import { EmptyState, PanelHeader, SectionLabel } from "../Rail";
import { Banner } from "../ui/Banner";
import { css, subtypeLabel } from "../AnnotateLayer";

/** An annotation as the panel lists it: saved (with the draft's edits) or new. */
export interface CommentItem {
  id: string;
  page: number;
  subtype: string;
  contents: string;
  author: string;
  modified: string | null;
  color: number[] | null;
  /** It can be deleted (and recoloured, with restyle), in a document that may be annotated. */
  deletable: boolean;
  /** Its text can be changed. */
  textEditable: boolean;
  /** Its colour can be changed. */
  restyle: boolean;
  /** Not saved yet. */
  pending: boolean;
  /** Changed in the draft. */
  edited: boolean;
}

/** The colours offered for annotations, RGB 0–1. */
export const annotationColors: { label: string; value: number[] }[] = [
  { label: "Yellow", value: [1, 0.85, 0.2] },
  { label: "Green", value: [0.45, 0.85, 0.4] },
  { label: "Blue", value: [0.35, 0.65, 1] },
  { label: "Pink", value: [1, 0.5, 0.75] },
  { label: "Red", value: [0.92, 0.2, 0.2] },
];

export function Swatches({ value, onChange, disabled }: { value: number[] | null; onChange: (c: number[]) => void; disabled?: boolean }) {
  const same = (a: number[] | null, b: number[]) => !!a && a.length === 3 && a.every((v, i) => Math.abs(v - b[i]) < 0.02);
  return (
    <div role="radiogroup" aria-label="Colour" className="flex items-center gap-1">
      {annotationColors.map((c) => (
        <button
          key={c.label}
          type="button"
          role="radio"
          aria-checked={same(value, c.value)}
          title={c.label}
          disabled={disabled}
          onClick={() => onChange(c.value)}
          style={{ background: css(c.value) }}
          className={cx("size-5 rounded-full ring-1 ring-black/15 disabled:opacity-40", same(value, c.value) && "ring-2 ring-fg ring-offset-1 ring-offset-bg")}
        />
      ))}
    </div>
  );
}

interface Props {
  items: CommentItem[];
  loading: boolean;
  selected: string | null;
  onSelect: (id: string) => void;
  onGoTo: (page: number) => void;
  onContents: (id: string, text: string) => void;
  onColor: (id: string, color: number[]) => void;
  onDelete: (id: string) => void;
  /** Why the document's annotations cannot change, if they cannot. */
  locked: string | null;
  /** The document is signed: saving keeps the signatures valid. */
  signed: boolean;
  changes: number;
  onSave: () => void;
  onDiscard: () => void;
}

/** The document's annotations, the unsaved changes to them, and saving them (into the document, or as a new copy when it is signed). */
export function CommentsPanel({ items, loading, selected, onSelect, onGoTo, onContents, onColor, onDelete, locked, signed, changes, onSave, onDiscard }: Props) {
  return (
    <>
      <PanelHeader title="Comments" />
      <div className="scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto px-3 pb-4">
        {locked && <Banner tone="warn">{locked}</Banner>}
        {changes > 0 && (
          <div className="space-y-2 rounded-xl bg-accent/8 p-3 text-xs">
            <p className="font-medium text-fg">
              {changes} unsaved change{changes === 1 ? "" : "s"}
            </p>
            <p className="text-fg-muted">
              {signed
                ? "Saved as a new copy; the original is not changed. The signatures stay valid and list the annotations as allowed changes."
                : "Saved into the document (⌘S)."}
            </p>
            <div className="flex gap-1.5">
              <Button size="sm" variant="primary" onClick={onSave}>
                {signed ? "Save annotated copy" : "Save"}
              </Button>
              <Button size="sm" variant="ghost" onClick={onDiscard}>
                Discard
              </Button>
            </div>
          </div>
        )}
        {loading ? (
          <p className="px-1 text-xs text-fg-muted">Reading the annotations…</p>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<MessageSquare className="size-5" />}
            title="No comments"
            detail={locked ? undefined : "Highlight text, add comments and draw with the Annotate tools in the toolbar."}
          />
        ) : (
          <>
            <SectionLabel>
              {items.length} annotation{items.length === 1 ? "" : "s"}
            </SectionLabel>
            {items.map((a) => (
              <Item
                key={a.id}
                a={a}
                selected={a.id === selected}
                onSelect={() => {
                  onSelect(a.id);
                  onGoTo(a.page);
                }}
                onContents={(t) => onContents(a.id, t)}
                onColor={(c) => onColor(a.id, c)}
                onDelete={() => onDelete(a.id)}
              />
            ))}
          </>
        )}
      </div>
    </>
  );
}

function Item({
  a,
  selected,
  onSelect,
  onContents,
  onColor,
  onDelete,
}: {
  a: CommentItem;
  selected: boolean;
  onSelect: () => void;
  onContents: (t: string) => void;
  onColor: (c: number[]) => void;
  onDelete: () => void;
}) {
  const text = useRef<HTMLTextAreaElement>(null);
  const card = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!selected) return;
    card.current?.scrollIntoView({ block: "nearest" });
    // A new comment is typed straight away.
    if (a.pending && a.subtype === "Text" && a.contents === "") text.current?.focus();
  }, [selected]);

  return (
    <div
      ref={card}
      onClick={selected ? undefined : onSelect}
      className={cx("rounded-xl p-3 ring-1 transition-colors", selected ? "bg-bg ring-accent" : "cursor-pointer bg-surface-2 ring-transparent hover:ring-line")}
    >
      <div className="flex items-center gap-2 text-xs">
        <span className="size-3 shrink-0 rounded-full ring-1 ring-black/15" style={{ background: css(a.color) }} />
        <span className="font-medium">{subtypeLabel(a.subtype)}</span>
        <span className="text-fg-muted">· page {a.page}</span>
        <span className="flex-1" />
        {a.pending ? <span className="text-accent">new</span> : a.edited ? <span className="text-accent">edited</span> : null}
      </div>
      {selected && a.textEditable ? (
        <textarea
          ref={text}
          value={a.contents}
          rows={3}
          placeholder={a.subtype === "Text" ? "Write a comment" : "Add a note"}
          onChange={(e) => onContents(e.target.value)}
          className="mt-2 w-full resize-y rounded-lg border border-line bg-bg px-2.5 py-1.5 text-[13px] outline-none placeholder:text-fg-muted/60 focus:border-accent"
        />
      ) : (
        a.contents && <p className="mt-1.5 line-clamp-4 text-[13px] whitespace-pre-wrap">{a.contents}</p>
      )}
      {(a.author || a.modified) && (
        <p className="mt-1.5 text-[11px] text-fg-muted">
          {a.author}
          {a.author && a.modified ? " · " : ""}
          {a.modified ? formatDateTime(a.modified) : ""}
        </p>
      )}
      {selected && a.deletable && (
        <div className="mt-2 flex items-center gap-2">
          {a.restyle && <Swatches value={a.color} onChange={onColor} />}
          <span className="flex-1" />
          <IconButton label="Delete" onClick={onDelete}>
            <Trash className="size-4" />
          </IconButton>
        </div>
      )}
    </div>
  );
}
