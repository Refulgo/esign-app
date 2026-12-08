import { useEffect, useState } from "react";
import { compression, onCompressProgress, type CompressMethods, type CompressResult, type DocumentMeta } from "../api";
import { errorMessage, formatBytes } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { SegmentedControl } from "./ui/controls";
import { Loader, Minimize } from "./ui/icons";
import { CheckIcon } from "./ui/Status";

type Method = "images" | "quartz";

/** The image presets (Go's compress.Presets). */
const presets = [
  { value: "high", label: "High quality", hint: "Images at up to 150 dpi, little visible loss." },
  { value: "medium", label: "Medium", hint: "Images at up to 110 dpi: good on screen, fine for most printing." },
  { value: "small", label: "Smallest", hint: "Images at up to 72 dpi: for reading on screen and sending by email." },
];

/**
 * "Compress": a smaller copy, written anew and opened in a tab. Images are recompressed in place (text, forms, bookmarks
 * and the password protection are kept), or a macOS Quartz filter draws the pages again.
 */
export function CompressDialog({ doc, encrypted, onClose, onOpened }: { doc: DocumentMeta; encrypted: boolean; onClose: () => void; onOpened: (m: DocumentMeta) => void }) {
  const [methods, setMethods] = useState<CompressMethods | null>(null);
  const [method, setMethod] = useState<Method>("images");
  const [preset, setPreset] = useState("medium");
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CompressResult | null>(null);

  useEffect(() => {
    compression.methods().then(
      (m) => {
        setMethods(m);
        const reduce = (m.filters ?? []).find((f) => f.name === "Reduce File Size") ?? m.filters?.[0];
        if (reduce) setFilter(reduce.path);
      },
      (e) => setError(errorMessage(e)),
    );
  }, []);
  useEffect(() => onCompressProgress((p) => p.docId === doc.id && setProgress({ done: p.done, total: p.total })), [doc.id]);

  const quartz = !!methods?.quartz && (methods.filters?.length ?? 0) > 0;
  const run = async () => {
    setError(null);
    try {
      const out = await compression.chooseOutput(doc.id);
      if (!out) return;
      setBusy(true);
      setProgress(null);
      const res = await compression.compress({ docId: doc.id, outPath: out, method, preset, filter });
      if (res.error) {
        if (res.error.code !== "cancelled") setError(res.error.message);
        return;
      }
      setResult(res);
      if (res.doc) onOpened(res.doc);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const saved = result && result.before > 0 ? Math.round((1 - result.after / result.before) * 100) : 0;

  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<Minimize className="mt-0.5 size-6 text-accent" />}
      title="Compress"
      subtitle={doc.name}
      footer={
        <>
          {busy && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              {method === "images" && progress && progress.total > 0 ? `Compressing… ${progress.done} of ${progress.total} image${progress.total === 1 ? "" : "s"}` : "Compressing…"}
            </span>
          )}
          <div className="flex-1" />
          {result ? (
            <Button size="sm" variant="primary" onClick={onClose}>
              Done
            </Button>
          ) : busy ? (
            method === "images" && (
              <Button size="sm" onClick={() => compression.cancel(doc.id)}>
                Stop
              </Button>
            )
          ) : (
            <>
              <Button size="sm" variant="ghost" onClick={onClose}>
                Cancel
              </Button>
              <Button size="sm" variant="primary" disabled={!methods || (method === "quartz" && (!filter || encrypted))} onClick={run}>
                Save smaller copy…
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="space-y-4 px-5 py-4 text-[13px]">
        {result ? (
          <p className="flex items-center gap-2 font-medium text-valid">
            <CheckIcon state={result.after < result.before ? "pass" : "info"} className="size-5" />
            {result.after < result.before
              ? `${formatBytes(result.before)} → ${formatBytes(result.after)} (${saved}% smaller). The copy is open in a new tab.`
              : `The copy is not smaller (${formatBytes(result.after)}): its images are already compact. It is open in a new tab.`}
          </p>
        ) : (
          <>
            <p className="text-fg-muted">Saves a smaller copy and opens it; the document itself is not changed.</p>
            {quartz && (
              <SegmentedControl<Method>
                value={method}
                onChange={setMethod}
                options={[
                  { value: "images", label: "Compress images" },
                  { value: "quartz", label: "Quartz filter" },
                ]}
              />
            )}
            {method === "images" ? (
              <div className="space-y-1.5">
                <SegmentedControl value={preset} onChange={setPreset} options={presets} />
                <p className="text-xs text-fg-muted">
                  {presets.find((p) => p.value === preset)?.hint} Text, fonts, form fields, bookmarks and the password protection are kept; an image is
                  replaced only when the new one is smaller.
                </p>
              </div>
            ) : (
              <div className="space-y-1.5">
                <select
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  aria-label="Quartz filter"
                  className="h-8 w-full rounded-lg border border-line bg-bg px-2 text-[13px] outline-none focus:border-accent"
                >
                  {(methods?.filters ?? []).map((f) => (
                    <option key={f.path} value={f.path}>
                      {f.name}
                    </option>
                  ))}
                </select>
                <p className="text-xs text-fg-muted">
                  The filters Preview offers (“Reduce File Size”, grey tones…). macOS draws the pages again: form fields and some document data may not be
                  kept.
                </p>
                {encrypted && <Banner tone="warn">A Quartz filter would remove the document's password protection: compress its images instead.</Banner>}
              </div>
            )}
          </>
        )}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
