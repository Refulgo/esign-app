import { useEffect, useState } from "react";
import { signingHistory, useSigningHistory, type HistoryEntry } from "../api";
import { fileName, formatDateTime } from "../format";
import { Button, IconButton } from "./ui/Button";
import { Row, Switch } from "./ui/controls";
import { ChevronLeft, ChevronRight, Clock, Download, FileText, Search, Trash, X } from "./ui/icons";
import { Dialog } from "./ui/Dialog";
import { Banner } from "./ui/Banner";
import { LtvBadge, QualifiedBadge } from "./ui/Status";
import { Section } from "./SettingsSection";
import { signatureTypes } from "./SignDialog";

const actionText: Record<string, string> = {
  sign: "Signed",
  "sign-batch": "Signed (several documents)",
  "validation-data": "Added verification information",
  "document-timestamp": "Added a document timestamp",
};

const sourceText: Record<string, string> = {
  keychain: "Keychain or token",
  p12: "Identity file",
};

/** How many entries a page of the history shows. */
const PAGE_SIZE = 20;

const entriesText = (n: number) => (n ? `${n} ${n === 1 ? "entry" : "entries"}` : "Nothing recorded yet.");

/** Settings › Signing history: the switch, and a button opening the history. */
export function SigningHistorySection({ keep, onKeep, onError }: { keep: boolean; onKeep: (v: boolean) => void; onError: (e: unknown) => void }) {
  const [open, setOpen] = useState(false);
  const summary = useSigningHistory(0, 0);
  const total = summary?.total ?? 0;
  return (
    <Section title="Signing history">
      <Row
        label="Keep a signing history"
        hint="Records each signature, verification information and document timestamp you add: when, the file and the certificate. Kept on this Mac only, without the documents' content."
      >
        <Switch label="Keep a signing history" checked={keep} onChange={onKeep} />
      </Row>
      {summary?.problem && (
        <div className="px-4 pb-3">
          <Banner tone="warn">{summary.problem}</Banner>
        </div>
      )}
      <Row label="History" hint={entriesText(total)}>
        <Button size="sm" disabled={!total} onClick={() => setOpen(true)}>
          <Clock className="size-3.5" />
          Show history
        </Button>
      </Row>
      {open && <SigningHistoryDialog onClose={() => setOpen(false)} onError={onError} />}
    </Section>
  );
}

/** The signing history, a page at a time, with export and clear. */
function SigningHistoryDialog({ onClose, onError }: { onClose: () => void; onError: (e: unknown) => void }) {
  const [page, setPage] = useState(0);
  const [confirmClear, setConfirmClear] = useState(false);
  const data = useSigningHistory(page * PAGE_SIZE, PAGE_SIZE);
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const act = (p: Promise<unknown>) => p.catch(onError);

  // Back to a page that still exists once entries are removed.
  useEffect(() => {
    if (data && page >= pages) setPage(pages - 1);
  }, [data, page, pages]);

  return (
    <Dialog
      open
      onClose={onClose}
      title="Signing history"
      subtitle={total ? `${entriesText(total)}, newest first` : entriesText(0)}
      className="max-w-2xl"
      footer={
        <>
          <Button size="sm" variant="ghost" disabled={!total} onClick={() => act(signingHistory.exportCSV())}>
            <Download className="size-3.5" />
            Export CSV
          </Button>
          {confirmClear ? (
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                setConfirmClear(false);
                act(signingHistory.clear());
              }}
            >
              Clear all {total}?
            </Button>
          ) : (
            <Button size="sm" variant="ghost" disabled={!total} onClick={() => setConfirmClear(true)}>
              <Trash className="size-3.5" />
              Clear
            </Button>
          )}
          <span className="flex-1" />
          <Button size="sm" variant="primary" onClick={onClose}>
            Done
          </Button>
        </>
      }
    >
      <div className="h-[28rem] divide-y divide-line overflow-y-auto">
        {data?.entries.map((e) => (
          <HistoryRow key={e.id} e={e} act={act} />
        ))}
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-between border-t border-line px-4 py-2 text-xs text-fg-muted">
          <span>
            {page * PAGE_SIZE + 1}–{Math.min(total, (page + 1) * PAGE_SIZE)} of {total}
          </span>
          <div className="flex items-center gap-1">
            <IconButton label="Previous page" disabled={page === 0} onClick={() => setPage(page - 1)}>
              <ChevronLeft className="size-4" />
            </IconButton>
            <span className="tabular-nums">
              Page {page + 1} of {pages}
            </span>
            <IconButton label="Next page" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>
              <ChevronRight className="size-4" />
            </IconButton>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function HistoryRow({ e, act }: { e: HistoryEntry; act: (p: Promise<unknown>) => void }) {
  const out = fileName(e.output);
  const details = [
    e.signer && `${e.signer}${e.issuer ? ` · issued by ${e.issuer}` : ""}`,
    e.source && sourceText[e.source],
    e.certify ? (signatureTypes[e.certify]?.label ?? `Certify: P${e.certify}`) : "",
    e.locked && "Locked the document",
    e.timestamp && `Timestamped ${formatDateTime(e.timestamp)}`,
  ].filter(Boolean);
  return (
    <div className="group flex items-start gap-3 px-4 py-2.5">
      <span className="mt-0.5 text-fg-muted">{e.action === "document-timestamp" ? <Clock className="size-4" /> : <FileText className="size-4" />}</span>
      <div className="min-w-0 flex-1">
        <p className="flex items-center gap-1.5">
          <span className="truncate font-medium" title={e.output}>
            {e.document && e.document !== out ? `${e.document} → ${out}` : out}
          </span>
          {e.qualified && <QualifiedBadge level={e.qualified} className="shrink-0" />}
          {e.ltv && <LtvBadge className="shrink-0" />}
        </p>
        <p className="truncate text-xs text-fg-muted">
          {actionText[e.action] ?? e.action} · {formatDateTime(e.at)}
        </p>
        {details.length > 0 && (
          <p className="truncate text-xs text-fg-muted" title={e.fingerprint ? `SHA-256 ${e.fingerprint}` : undefined}>
            {details.join(" · ")}
          </p>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-0.5 opacity-60 group-hover:opacity-100">
        <IconButton label={`Open ${out}`} onClick={() => act(signingHistory.open(e.id))}>
          <FileText className="size-4" />
        </IconButton>
        <IconButton label={`Show ${out} in Finder`} onClick={() => act(signingHistory.reveal(e.id))}>
          <Search className="size-4" />
        </IconButton>
        <IconButton label="Remove from the history" onClick={() => act(signingHistory.remove(e.id))}>
          <X className="size-4" />
        </IconButton>
      </div>
    </div>
  );
}
