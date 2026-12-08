import { useEffect, useState, type ReactNode } from "react";
import { documents, type DocumentMeta, type EncryptionInfo } from "../../api";
import type { DocInfo, PDFDocumentProxy } from "../../pdf/pdf";
import { metadata } from "../../pdf/pdf";
import { errorMessage, formatBytes, formatDateTime } from "../../format";
import { PanelHeader, SectionLabel } from "../Rail";
import { Button } from "../ui/Button";
import { PasswordInput } from "../ui/PasswordInput";

interface Props {
  meta: DocumentMeta;
  pdf: PDFDocumentProxy;
  onReveal: () => void;
  /** The document's encryption, or null. */
  encryption: EncryptionInfo | null;
  /** Opens the protection dialog; null when the document can't be protected (signed, XFA). */
  onProtect: (() => void) | null;
}

export function InfoPanel({ meta, pdf, onReveal, encryption, onProtect }: Props) {
  const [info, setInfo] = useState<DocInfo | null>(null);
  useEffect(() => {
    metadata(pdf).then(setInfo, () => setInfo({}));
  }, [pdf]);

  return (
    <>
      <PanelHeader title="Document" />
      <div className="scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto px-3 pb-4">
        <SectionLabel>File</SectionLabel>
        <Card>
          <Field label="Name">{meta.name}</Field>
          <Field label="Location">
            <button type="button" onClick={onReveal} className="text-left break-all hover:text-accent" title="Show in Finder">
              {meta.path.replace(/\/[^/]*$/, "") || "/"}
            </button>
          </Field>
          <Field label="Size">{formatBytes(meta.size)}</Field>
          <Field label="Pages">{pdf.numPages}</Field>
          <Field label="Modified">{formatDateTime(meta.modified)}</Field>
        </Card>
        <SectionLabel>Properties</SectionLabel>
        <Card>
          {info === null ? (
            <Field label="">Loading…</Field>
          ) : (
            <>
              <Field label="Title">{info.title ?? "—"}</Field>
              <Field label="Author">{info.author ?? "—"}</Field>
              {info.subject && <Field label="Subject">{info.subject}</Field>}
              <Field label="Creator">{info.creator ?? "—"}</Field>
              <Field label="Producer">{info.producer ?? "—"}</Field>
              <Field label="Created">{formatDateTime(info.created)}</Field>
              <Field label="Modified">{formatDateTime(info.modified)}</Field>
              <Field label="PDF version">{info.pdfVersion ?? "—"}</Field>
            </>
          )}
        </Card>
        <SectionLabel>Security</SectionLabel>
        <Security docId={meta.id} encryption={encryption} onProtect={onProtect} />
      </div>
    </>
  );
}

function Card({ children }: { children: ReactNode }) {
  return <dl className="grid grid-cols-[88px_1fr] gap-x-3 gap-y-2 rounded-xl bg-surface-2 p-3.5 text-xs">{children}</dl>;
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 wrap-break-word select-text">{children}</dd>
    </>
  );
}

const printText = { none: "Not allowed", low: "Low resolution", high: "Allowed", "": "Allowed" } as const;

/** The document's protection: its cipher, passwords and what it allows, and a way to enter its permissions password. */
function Security({ docId, encryption: e, onProtect }: { docId: string; encryption: EncryptionInfo | null; onProtect: (() => void) | null }) {
  const [asking, setAsking] = useState(false);
  const [pw, setPw] = useState("");
  const [message, setMessage] = useState("");
  const unlock = async () => {
    setMessage("");
    try {
      const res = await documents.unlock(docId, pw);
      if (!res.ok) return setMessage("That password is not correct.");
      if (!res.owner) return setMessage("That is the password to open the document, not its permissions password.");
      setAsking(false);
      setPw("");
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };
  const allowed = (b: boolean) => (e?.owner || b ? "Allowed" : "Not allowed");
  return (
    <div className="space-y-2">
      <Card>
        {!e ? (
          <Field label="Encryption">None</Field>
        ) : (
          <>
            <Field label="Encryption">{e.method || "—"}</Field>
            <Field label="Open password">{e.openPassword ? "Required" : "None"}</Field>
            {!e.locked && (
              <>
                <Field label="Printing">{e.owner ? "Allowed" : printText[e.perms.print]}</Field>
                <Field label="Changing">{allowed(e.perms.modify)}</Field>
                <Field label="Pages">{allowed(e.perms.assemble)}</Field>
                <Field label="Comments">{allowed(e.perms.annotate)}</Field>
                <Field label="Forms">{allowed(e.perms.fillForms)}</Field>
                <Field label="Copying">{allowed(e.perms.copy)}</Field>
                {e.owner && <Field label="">Unlocked with the permissions password, or nothing is restricted.</Field>}
              </>
            )}
          </>
        )}
      </Card>
      {e && !e.locked && !e.owner && !asking && (
        <Button size="sm" onClick={() => setAsking(true)}>
          Enter permissions password…
        </Button>
      )}
      {asking && (
        <div className="flex flex-wrap items-center gap-2">
          <PasswordInput value={pw} onChange={setPw} onEnter={unlock} autoFocus placeholder="Permissions password" className="min-w-0 flex-1 text-xs" />
          <Button size="sm" variant="primary" disabled={!pw} onClick={unlock}>
            Unlock
          </Button>
        </div>
      )}
      {message && <p className="text-xs text-warning">{message}</p>}
      {onProtect && !e?.locked && (
        <Button size="sm" onClick={onProtect}>
          {e ? "Change protection…" : "Protect with a password…"}
        </Button>
      )}
    </div>
  );
}
