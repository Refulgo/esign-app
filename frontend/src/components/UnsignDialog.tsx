import { useState } from "react";
import { documents, type DocumentMeta } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { Copy, Loader } from "./ui/icons";

/**
 * "Remove signatures": a copy with each signature's appearance drawn into its page as plain content and the signature
 * fields removed, written anew (no earlier versions) and opened in a tab. The document itself is not changed.
 */
export function UnsignDialog({ doc, signedCount, onClose, onOpened }: { doc: DocumentMeta; signedCount: number; onClose: () => void; onOpened: (m: DocumentMeta) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setError(null);
    try {
      const out = await documents.chooseUnsignOutput(doc.id);
      if (!out) return;
      setBusy(true);
      const res = await documents.unsign({ docId: doc.id, outPath: out });
      if (res.error) {
        if (res.error.code !== "cancelled") setError(res.error.message);
        return;
      }
      if (res.doc) onOpened(res.doc);
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const [signatures, are] = signedCount === 1 ? ["signature", "is"] : [`${signedCount} signatures`, "are"];
  return (
    <Dialog
      open
      onClose={() => !busy && onClose()}
      className="max-w-lg"
      icon={<Copy className="mt-0.5 size-6 text-accent" />}
      title="Remove Signatures"
      subtitle={doc.name}
      footer={
        <>
          {busy && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              Saving…
            </span>
          )}
          <div className="flex-1" />
          <Button size="sm" variant="ghost" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={busy} onClick={run}>
            Save copy without signatures…
          </Button>
        </>
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        <p>
          Saves a copy in which the {signatures} {are} drawn into the page as plain content, and opens it. The document itself is
          not changed.
        </p>
        <p className="text-fg-muted">
          The copy still looks signed, but it is not: nobody can verify who signed it or that it was not changed since. Its earlier versions are not kept.
          Unlike the signed document, it can be protected with a password, have its pages organized or fields added. Empty signature fields and other form
          fields stay as they are.
        </p>
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}
