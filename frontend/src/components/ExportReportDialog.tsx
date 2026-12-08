import { useState } from "react";
import { validation, type DocumentMeta } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { SegmentedControl } from "./ui/controls";
import { Download } from "./ui/icons";

type Format = "pdf" | "json";

const formats: Record<Format, string> = {
  pdf: "A readable report to attach to an audit or send to a client: every signature's signer, signing time, qualification, certificate chain, revocation status, LTV and changes after signing.",
  json: "The same results as structured data, for scripts and archiving tools.",
};

/** Saves the latest verification results of a document as a PDF or JSON report (Go's internal/report). */
export function ExportReportDialog({ doc, onClose }: { doc: DocumentMeta; onClose: () => void }) {
  const [format, setFormat] = useState<Format>("pdf");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setError(null);
    setBusy(true);
    try {
      if (await validation.exportReport(doc.id, format)) onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      className="max-w-md"
      icon={<Download className="mt-0.5 size-6 text-accent" />}
      title="Export verification report"
      subtitle={doc.name}
      footer={
        <>
          <div className="flex-1" />
          <Button size="sm" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={busy} onClick={run}>
            Export
          </Button>
        </>
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        <SegmentedControl
          value={format}
          onChange={setFormat}
          options={(Object.keys(formats) as Format[]).map((f) => ({ value: f, label: f.toUpperCase() }))}
        />
        <p className="text-fg-muted">{formats[format]}</p>
        <p className="text-xs text-fg-muted">The report states the results of the latest check, with the settings and trusted lists it used.</p>
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
