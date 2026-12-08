import { useEffect, useState } from "react";
import { documents, pageTools, type DocumentMeta, type PageRange } from "../api";
import { errorMessage, fileName } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { SegmentedControl } from "./ui/controls";
import { Scissors } from "./ui/icons";
import { CheckIcon } from "./ui/Status";

interface Props {
  doc: DocumentMeta;
  pageCount: number;
  onClose: () => void;
  onOpened: (meta: DocumentMeta) => void;
}

type Mode = "every" | "custom";

/** Parts of `size` pages each (the last may be shorter). */
function everyN(size: number, n: number): PageRange[] {
  const out: PageRange[] = [];
  for (let from = 1; from <= n; from += Math.max(1, size)) out.push({ from, to: Math.min(from + Math.max(1, size) - 1, n) });
  return out;
}

const rangeText = (r: PageRange) => (r.from === r.to ? `page ${r.from}` : `pages ${r.from}–${r.to}`);

/** Splits a document into several files, "<name>.part-N.pdf", in a folder the user picks (Go's pages.Split). */
export function SplitDialog({ doc, pageCount, onClose, onOpened }: Props) {
  const [mode, setMode] = useState<Mode>("every");
  const [size, setSize] = useState(1);
  const [custom, setCustom] = useState("");
  const [ranges, setRanges] = useState<PageRange[]>(() => everyN(1, pageCount));
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [written, setWritten] = useState<string[] | null>(null);

  useEffect(() => {
    if (mode === "every") {
      setRanges(everyN(size, pageCount));
      setProblem(null);
      return;
    }
    if (!custom.trim()) {
      setRanges([]);
      setProblem(null);
      return;
    }
    let live = true;
    const t = setTimeout(
      () =>
        pageTools.parseRanges(custom, pageCount).then(
          (r) => live && (setRanges(r), setProblem(null)),
          (e) => live && (setRanges([]), setProblem(errorMessage(e))),
        ),
      200,
    );
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [mode, size, custom, pageCount]);

  const run = async () => {
    setError(null);
    try {
      const folder = await pageTools.chooseFolder(doc.id);
      if (!folder) return;
      setBusy(true);
      const res = await pageTools.split(doc.id, ranges, folder);
      if (res.error) return setError(res.error.message);
      setWritten(res.paths ?? []);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const open = (path: string) => documents.open(path).then((m) => m && onOpened(m), (e) => setError(errorMessage(e)));

  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<Scissors className="mt-0.5 size-6 text-accent" />}
      title="Split into several files"
      subtitle={doc.name}
      footer={
        written ? (
          <>
            <Button size="sm" variant="ghost" onClick={() => written[0] && documents.revealFile(written[0])}>
              Show in Finder
            </Button>
            <div className="flex-1" />
            <Button size="sm" variant="primary" onClick={onClose}>
              Done
            </Button>
          </>
        ) : (
          <>
            <div className="flex-1" />
            <Button size="sm" variant="ghost" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button size="sm" variant="primary" disabled={busy || ranges.length === 0} onClick={run}>
              Split into {ranges.length} file{ranges.length === 1 ? "" : "s"}…
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        {!written ? (
          <>
            <SegmentedControl<Mode>
              value={mode}
              onChange={setMode}
              options={[
                { value: "every", label: "Every few pages" },
                { value: "custom", label: "Page ranges" },
              ]}
            />
            {mode === "every" ? (
              <label className="flex items-center gap-2">
                A new file every
                <input
                  type="number"
                  min={1}
                  max={pageCount}
                  value={size}
                  onChange={(e) => setSize(Math.max(1, Math.min(pageCount, Number(e.target.value) || 1)))}
                  className="h-8 w-20 rounded-lg border border-line bg-bg px-2 tabular-nums outline-none focus:border-accent"
                />
                page{size === 1 ? "" : "s"}, of {pageCount}.
              </label>
            ) : (
              <label className="block space-y-1">
                <span className="text-fg-muted">One file per range, such as “1-3, 4, 5-”.</span>
                <input
                  autoFocus
                  value={custom}
                  onChange={(e) => setCustom(e.target.value)}
                  placeholder={`1-${Math.ceil(pageCount / 2)}, ${Math.ceil(pageCount / 2) + 1}-`}
                  className="h-8 w-full rounded-lg border border-line bg-bg px-2 outline-none focus:border-accent"
                />
              </label>
            )}
            {problem && <Banner tone="warn">{problem}</Banner>}
            {ranges.length > 0 && (
              <p className="text-xs text-fg-muted">
                {ranges.slice(0, 6).map(rangeText).join(", ")}
                {ranges.length > 6 && `, … (${ranges.length} files)`}. Each file is named “{fileName(doc.name).replace(/\.pdf$/i, "")}.part-N.pdf”.
              </p>
            )}
          </>
        ) : (
          <>
            <p className="flex items-center gap-2 font-medium text-valid">
              <CheckIcon state="pass" className="size-5" />
              {written.length} file{written.length === 1 ? "" : "s"} saved.
            </p>
            <ul className="space-y-1">
              {written.map((p) => (
                <li key={p} className="flex items-center gap-2">
                  <span className="min-w-0 flex-1 truncate" title={p}>
                    {fileName(p)}
                  </span>
                  <Button size="sm" variant="ghost" onClick={() => open(p)}>
                    Open
                  </Button>
                </li>
              ))}
            </ul>
          </>
        )}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
