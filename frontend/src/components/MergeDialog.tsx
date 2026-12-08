import { useEffect, useState } from "react";
import { pageTools, type DocumentMeta } from "../api";
import { errorMessage, fileName } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, IconButton, cx } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { ArrowDown, ArrowUp, Files, Loader, Plus, X } from "./ui/icons";

interface Props {
  open: boolean;
  /** Documents listed first (the document shown, when there is one). */
  initial: string[];
  onClose: () => void;
  onOpened: (meta: DocumentMeta) => void;
}

/** Merges PDFs into one new document, in the order listed (Go's pages.Merge). */
export function MergeDialog({ open, initial, onClose, onOpened }: Props) {
  return open ? <MergeBody initial={initial} onClose={onClose} onOpened={onOpened} /> : null;
}

function MergeBody({ initial, onClose, onOpened }: Omit<Props, "open">) {
  const [paths, setPaths] = useState<string[]>(initial);
  // Why each file cannot be merged ("" when it can), as Go checks it.
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragged, setDragged] = useState<number | null>(null);

  useEffect(() => {
    for (const p of paths) {
      if (p in problems) continue;
      pageTools.check(p).then(
        (reason) => setProblems((cur) => ({ ...cur, [p]: reason })),
        (e) => setProblems((cur) => ({ ...cur, [p]: errorMessage(e) })),
      );
    }
  }, [paths, problems]);

  const add = async () => {
    try {
      const chosen = await pageTools.chooseDocuments("Choose Documents to Merge");
      setPaths((cur) => [...cur, ...chosen.filter((p) => !cur.includes(p))]);
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const move = (from: number, to: number) =>
    setPaths((cur) => {
      if (to < 0 || to >= cur.length || from === to) return cur;
      const next = [...cur];
      const [p] = next.splice(from, 1);
      next.splice(to, 0, p);
      return next;
    });

  const blocked = paths.some((p) => problems[p] !== "");
  const merge = async () => {
    setError(null);
    try {
      const out = await pageTools.chooseMergeOutput(paths[0]);
      if (!out) return;
      setBusy(true);
      const res = await pageTools.merge(paths, out);
      if (res.error) return setError(res.error.message);
      if (res.doc) onOpened(res.doc);
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<Files className="mt-0.5 size-6 text-accent" />}
      title="Merge documents"
      subtitle="One new PDF with every page, in this order"
      footer={
        <>
          <Button size="sm" disabled={busy} onClick={add}>
            <Plus className="size-3.5" />
            Add PDFs…
          </Button>
          <div className="flex-1" />
          <Button size="sm" variant="ghost" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={busy || paths.length < 2 || blocked} onClick={merge}>
            {busy && <Loader className="size-3.5 animate-spin" />}
            Merge and save…
          </Button>
        </>
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        {paths.length === 0 ? (
          <p className="text-fg-muted">Add the PDFs to merge. Signed documents can't be merged: their signatures would no longer be valid.</p>
        ) : (
          <ol className="space-y-1">
            {paths.map((p, i) => (
              <li
                key={p}
                draggable={!busy}
                onDragStart={() => setDragged(i)}
                onDragOver={(e) => {
                  e.preventDefault();
                  if (dragged !== null && dragged !== i) {
                    move(dragged, i);
                    setDragged(i);
                  }
                }}
                onDragEnd={() => setDragged(null)}
                className={cx("flex items-center gap-2 rounded-lg bg-surface-2 px-2.5 py-1.5", dragged === i && "opacity-50")}
              >
                <span className="w-5 text-right text-xs text-fg-muted tabular-nums">{i + 1}</span>
                <span className="min-w-0 flex-1" title={p}>
                  <span className="block truncate">{fileName(p)}</span>
                  {problems[p] && <span className="block text-xs text-invalid">{problems[p]}</span>}
                </span>
                <IconButton label="Move up" disabled={busy || i === 0} onClick={() => move(i, i - 1)}>
                  <ArrowUp />
                </IconButton>
                <IconButton label="Move down" disabled={busy || i === paths.length - 1} onClick={() => move(i, i + 1)}>
                  <ArrowDown />
                </IconButton>
                <IconButton label="Remove" disabled={busy} onClick={() => setPaths((cur) => cur.filter((x) => x !== p))}>
                  <X />
                </IconButton>
              </li>
            ))}
          </ol>
        )}
        {paths.length === 1 && <p className="text-xs text-fg-muted">Add at least one more PDF.</p>}
        <p className="text-xs text-fg-muted">The files are not changed. The first one's bookmarks and properties are kept; form fields are kept from all of them.</p>
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
