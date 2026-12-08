import { useEffect, useMemo, useState } from "react";
import { ocr, onOcrProgress, settings, type DocumentMeta, type OCRResult } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, IconButton, cx } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { SegmentedControl } from "./ui/controls";
import { Loader, ScanText, X } from "./ui/icons";
import { CheckIcon } from "./ui/Status";

interface Props {
  doc: DocumentMeta;
  pageCount: number;
  onClose: () => void;
}

const names = new Intl.DisplayNames(["en"], { type: "language" });
const languageName = (code: string) => {
  try {
    return names.of(code) ?? code;
  } catch {
    return code;
  }
};

/**
 * "Recognize text": Apple's Vision reads the scanned pages, and their words are added as invisible text over them, in
 * the document's unsaved state, so they can be searched, selected and copied (Go's ocr.Run).
 */
export function OcrDialog({ doc, pageCount, onClose }: Props) {
  const [textless, setTextless] = useState<number[] | null>(null);
  const [all, setAll] = useState(false);
  const [available, setAvailable] = useState(true);
  const [languages, setLanguages] = useState<string[]>([]);
  const [langs, setLangs] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<OCRResult | null>(null);

  useEffect(() => {
    ocr.available().then(setAvailable, () => setAvailable(false));
    ocr.languages().then(setLanguages, () => {});
    settings.get().then((s) => setLangs(s.ocrLanguages ?? []), () => {});
    ocr.pagesWithoutText(doc.id).then(
      (p) => {
        setTextless(p);
        if (p.length === 0) setAll(true);
      },
      (e) => setError(errorMessage(e)),
    );
  }, [doc.id]);
  useEffect(() => onOcrProgress((p) => p.docId === doc.id && setProgress({ done: p.done, total: p.total })), [doc.id]);

  const choices = useMemo(() => languages.filter((l) => !langs.includes(l)).sort((a, b) => languageName(a).localeCompare(languageName(b))), [languages, langs]);

  const run = async () => {
    setError(null);
    try {
      setBusy(true);
      setProgress(null);
      const res = await ocr.recognize(doc.id, all, langs);
      if (res.error) {
        if (res.error.code !== "cancelled") setError(res.error.message);
        return;
      }
      setResult(res);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const count = all ? pageCount : (textless?.length ?? 0);

  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<ScanText className="mt-0.5 size-6 text-accent" />}
      title="Recognize text"
      subtitle={doc.name}
      footer={
        <>
          {busy && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              {progress ? `Recognizing… ${progress.done} of ${progress.total} page${progress.total === 1 ? "" : "s"}` : "Starting…"}
            </span>
          )}
          <div className="flex-1" />
          {result ? (
            <Button size="sm" variant="primary" onClick={onClose}>
              Done
            </Button>
          ) : busy ? (
            <Button size="sm" onClick={() => ocr.cancel(doc.id)}>
              Stop
            </Button>
          ) : (
            <>
              <Button size="sm" variant="ghost" onClick={onClose}>
                Cancel
              </Button>
              <Button size="sm" variant="primary" disabled={!available || textless === null || count === 0} onClick={run}>
                Recognize text
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="space-y-4 px-5 py-4 text-[13px]">
        {result ? (
          <p className="flex items-center gap-2 font-medium text-valid">
            <CheckIcon state="pass" className="size-5" />
            Text added to {result.pages} page{result.pages === 1 ? "" : "s"}. Save the document (⌘S) to keep it.
          </p>
        ) : (
          <>
            <p className="text-fg-muted">
              The pages are read on this Mac (Apple Vision; nothing is sent anywhere), and the words found are added as invisible text over them, so
              they can be searched, selected and copied. The text is added to the document when you save it (⌘S).
            </p>
            {!available && <Banner tone="warn">Text recognition needs macOS.</Banner>}
            <div className="space-y-1.5">
              <p className="font-medium">Pages</p>
              <SegmentedControl<"textless" | "all">
                value={all ? "all" : "textless"}
                onChange={(v) => setAll(v === "all")}
                options={[
                  { value: "textless", label: textless === null ? "Pages without text" : `Pages without text (${textless.length})` },
                  { value: "all", label: `All pages (${pageCount})` },
                ]}
              />
              {textless?.length === 0 && !all && <p className="text-xs text-fg-muted">Every page already has text.</p>}
              {all && (textless?.length ?? 0) < pageCount && (
                <p className="text-xs text-fg-muted">Pages that already have text get it a second time; use this when their text is wrong or incomplete.</p>
              )}
            </div>
            <div className="space-y-1.5">
              <p className="font-medium">Languages</p>
              <div className="flex flex-wrap items-center gap-1.5">
                {langs.length === 0 && <span className="text-xs text-fg-muted">Detected automatically.</span>}
                {langs.map((l, i) => (
                  <span key={l} className={cx("inline-flex h-7 items-center gap-1 rounded-lg bg-surface-2 pr-0.5 pl-2.5 text-xs", i === 0 && "font-medium")}>
                    {languageName(l)}
                    <IconButton label={`Remove ${languageName(l)}`} className="size-6" onClick={() => setLangs((cur) => cur.filter((x) => x !== l))}>
                      <X className="size-3.5" />
                    </IconButton>
                  </span>
                ))}
                {choices.length > 0 && (
                  <select
                    value=""
                    onChange={(e) => e.target.value && setLangs((cur) => [...cur, e.target.value])}
                    aria-label="Add a language"
                    className="h-7 rounded-lg border border-line bg-bg px-2 text-xs outline-none focus:border-accent"
                  >
                    <option value="">Add a language…</option>
                    {choices.map((l) => (
                      <option key={l} value={l}>
                        {languageName(l)}
                      </option>
                    ))}
                  </select>
                )}
              </div>
              <p className="text-xs text-fg-muted">Listing the document's languages, most used first, improves accuracy.</p>
            </div>
          </>
        )}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
