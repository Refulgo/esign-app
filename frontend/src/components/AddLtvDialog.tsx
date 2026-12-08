import { useEffect, useState } from "react";
import { onSigningProgress, signing, useTsaConfigured, type DocumentMeta, type LTVResult, type SigningStep } from "../api";
import { errorMessage, formatDateTime } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, cx } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { NotRecorded } from "./HistoryNote";
import { Loader, ShieldCheck } from "./ui/icons";
import { CheckIcon } from "./ui/Status";
import { Toggle } from "./SignDialog";

interface Props {
  doc: DocumentMeta;
  onClose: () => void;
  /** The copy with validation data was saved and opened. */
  onOpened: (meta: DocumentMeta) => void;
  /** Starts with the document timestamp on (renewing the document's protection). */
  renew?: boolean;
}

const stepText: Partial<Record<SigningStep, string>> = {
  "validation-data": "Asking the certificate authorities…",
  timestamp: "Asking the timestamp server…",
  saving: "Saving…",
};

/**
 * "Add verification information": revocation data for every signature, and optionally a document timestamp (PAdES-LTA)
 * with its own, saved as a new copy (Go's sign.AddValidationData / sign.ArchiveLTV).
 */
export function AddLtvDialog({ doc, onClose, onOpened, renew }: Props) {
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<SigningStep>("validation-data");
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<LTVResult | null>(null);
  const tsa = useTsaConfigured();
  const [wantTimestamp, setTimestamp] = useState(!!renew);
  const timestamp = wantTimestamp && !!tsa;
  useEffect(() => onSigningProgress((p) => setStep(p.step)), []);

  const run = async () => {
    setError(null);
    try {
      const out = await signing.chooseLTVOutput(doc.id);
      if (!out) return; // cancelled
      setBusy(true);
      setStep("validation-data");
      const res = await signing.addValidationData(doc.id, out, timestamp);
      if (res.error) {
        setError(res.error.message);
        return;
      }
      if (res.doc) onOpened(res.doc);
      setResult(res);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const signatures = result?.signatures ?? [];
  const lacking = signatures.filter((s) => (s.missing ?? []).length > 0);

  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<ShieldCheck className="mt-0.5 size-6 text-accent" />}
      title="Add verification information"
      subtitle={doc.name}
      footer={
        <>
          {busy && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              {stepText[step] ?? "Working…"}
            </span>
          )}
          <div className="flex-1" />
          {result ? (
            <Button size="sm" variant="primary" onClick={onClose}>
              Done
            </Button>
          ) : (
            <>
              <Button size="sm" variant="ghost" disabled={busy} onClick={onClose}>
                Cancel
              </Button>
              <Button size="sm" variant="primary" disabled={busy} onClick={run}>
                Add and save a copy
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        {!result ? (
          <>
            <p>
              Embeds the revocation status of every signer's certificates (OCSP and CRL answers), so the signatures can still be checked after the
              certificates expire (long-term validation, LTV).
            </p>
            <p className="text-fg-muted">
              Refulgo eSign contacts the certificate authorities, then saves the result as a new copy and opens it. The original file is not changed, and
              the signatures stay valid.
            </p>
            <div className="-mx-1 rounded-lg border border-line px-1 py-1">
              <Toggle
                label="Also add a document timestamp (PAdES-LTA)"
                hint={
                  tsa === false
                    ? "Set a timestamp server in Settings › Signing to use this."
                    : "Seals the document and its verification information with a timestamp, so they stay verifiable after the certificates expire. Add a new one before the timestamp server's certificate expires to extend it."
                }
                checked={timestamp}
                disabled={busy || !tsa}
                onChange={setTimestamp}
              />
            </div>
          </>
        ) : (
          <>
            <p className={cx("flex items-center gap-2 font-medium", result.doc ? "text-valid" : "text-warning")}>
              <CheckIcon state={result.doc ? "pass" : "warn"} className="size-5" />
              {result.doc ? "Saved. The copy is open in a new tab." : "Nothing could be added, so no copy was saved."}
            </p>
            {result.timestamp && result.timestampTime && (
              <p className="text-fg-muted">
                Document timestamp added at {formatDateTime(result.timestampTime)}
                {(result.timestamp.missing ?? []).length > 0 ? `, without all of its own verification information: ${(result.timestamp.missing ?? []).join("; ")}.` : "."}
              </p>
            )}
            {lacking.length > 0 && (
              <Banner tone="warn">
                {lacking.length} of {signatures.length} signature{signatures.length === 1 ? "" : "s"} could not be fully covered:
                <ul className="mt-1 list-disc pl-4">
                  {lacking.map((s) => (
                    <li key={s.field}>
                      {s.field}: {(s.missing ?? []).join("; ")}
                    </li>
                  ))}
                </ul>
              </Banner>
            )}
            {result.notRecorded && <NotRecorded what="This change" />}
          </>
        )}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
