import type { ReactNode } from "react";
import { profileName } from "../../profiles";
import type { DocumentStatus, Revision, Signature } from "../../types";
import { comparableRevision, useTsaConfigured, type EmptyField, type SignTarget, type ValidationState } from "../../api";
import { formatDate, formatDateTime } from "../../format";
import { Banner } from "../ui/Banner";
import { Button, cx } from "../ui/Button";
import { LtvBadge, QualifiedBadge, StatusIcon, statusSoft, trustText } from "../ui/Status";
import { AlertTriangle, ChevronRight, Columns, Copy, Download, Pen, RefreshCw, ShieldCheck } from "../ui/icons";
import { PanelHeader, SectionLabel } from "../Rail";

const summary: Record<DocumentStatus, { title: string; detail: string }> = {
  locked: {
    title: "Protected with a password",
    detail: "Enter the document's password to open it and check its signatures.",
  },
  valid: {
    title: "Signed and all signatures are valid",
    detail: "The signed content has not been modified, and every signer is trusted.",
  },
  unknown: {
    title: "At least one signature needs review",
    detail: "A signer's identity or a timestamp could not be confirmed. Open a signature for details.",
  },
  invalid: {
    title: "At least one signature is invalid",
    detail: "The document has been altered or corrupted since it was signed.",
  },
  unsigned: {
    title: "This document is not signed",
    detail: "It does not contain any signatures.",
  },
  unchecked: {
    title: "Signatures not checked",
    detail: "Checking signatures when a document opens is turned off in Settings.",
  },
  checking: {
    title: "Checking signatures…",
    detail: "Validating against the EU trusted lists and the certificates you trust.",
  },
};

interface Props {
  status: DocumentStatus;
  validation?: ValidationState;
  onGoTo: (page: number) => void;
  onDetails: (id: string) => void;
  onVerify: () => void;
  /** Signs an empty signature field. */
  onSignField: (t: SignTarget) => void;
  /** Adds validation data for every signature (a new copy); renew starts with a document timestamp. */
  onAddLtv: (renew?: boolean) => void;
  /** Exports a verification report. */
  onExport: () => void;
  /** Compares revision `number` of the file with the current document. */
  onCompare: (number: number) => void;
  /** Saves a copy without the signatures (drawn into the pages). */
  onUnsign: () => void;
}

export function SignaturesPanel({ status, validation, onGoTo, onDetails, onVerify, onSignField, onAddLtv, onExport, onCompare, onUnsign }: Props) {
  const s = summary[status];
  const signatures = validation?.signatures ?? [];
  const empty = validation?.emptyFields ?? [];
  const revisions = validation?.revisions ?? [];
  const tsa = useTsaConfigured();
  const protectionEnded = !!validation?.renewBy && new Date(validation.renewBy) < new Date();
  // Changes after the last signature, once each, and that signature's
  // version of the file to compare with.
  const unsigned = [...new Set((validation?.unsignedChanges ?? []).map((c) => c.label))];
  const lastSig = signatures.reduce<(typeof signatures)[number] | undefined>((a, b) => (!a || b.revision > a.revision ? b : a), undefined);
  const signedVersion = lastSig && comparableRevision(lastSig, revisions);
  // Something to add: verification data a signature lacks, or (with a
  // timestamp server) a document timestamp to extend long-term validity.
  const canAddLtv = !!validation?.canAddValidationData && signatures.length > 0 && (tsa || signatures.some((sig) => !sig.ltv));

  return (
    <>
      <PanelHeader
        title="Signatures"
        actions={
          validation?.done && signatures.length > 0 ? (
            <Button size="sm" variant="ghost" onClick={onVerify} title="Check the signatures again">
              <RefreshCw className="size-3.5" />
              Recheck
            </Button>
          ) : undefined
        }
      />
      <div className="scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto px-3 pb-4">
        {!validation ? (
          <p className="px-1 text-xs text-fg-muted">Looking for signatures…</p>
        ) : (
          <div className={cx("flex gap-3 rounded-xl p-3.5", statusSoft(status))}>
            <StatusIcon status={status} className="mt-px size-5" />
            <div className="min-w-0">
              <p className="font-medium">{s.title}</p>
              <p className="mt-0.5 text-xs text-fg-muted">
                {validation?.error
                  ? `The signatures could not be read: ${validation.error}`
                  : status === "unsigned" && empty.length > 0
                    ? "It has empty signature fields."
                    : status === "unchecked"
                      ? `${validation.signedCount} signature${validation.signedCount === 1 ? "" : "s"} found. ${s.detail}`
                      : s.detail}
              </p>
              {validation?.profile && signatures.length > 0 && (
                <p className="mt-1 text-xs text-fg-muted">Checked with the {profileName(validation.profile)} profile.</p>
              )}
              {status === "unchecked" && (
                <Button size="sm" variant="primary" className="mt-2.5" onClick={onVerify}>
                  Check signatures
                </Button>
              )}
            </div>
          </div>
        )}

        {validation?.xfa &&
          (validation.xfa.problem ? (
            <Banner tone="warn">
              {validation.notSignable} The page shows what the file holds instead; its signature fields are listed below.
            </Banner>
          ) : (
            <div className="rounded-xl bg-surface-2 p-3.5 text-xs">
              <p className="font-medium text-fg">XFA form</p>
              <p className="mt-0.5 text-fg-muted">
                {validation.xfa.rendered
                  ? "The form was drawn into the page when it was first signed. It is signed only in its own signature fields."
                  : "Refulgo eSign draws the form from its data; its scripts do not run. Signing it in one of its signature fields writes the drawn page into the copy."}
              </p>
            </div>
          ))}

        {validation?.done && unsigned.length > 0 && (
          <div className="rounded-xl bg-warning/10 p-3.5 text-xs">
            <p className="flex items-center gap-1.5 font-medium text-fg">
              <AlertTriangle className="size-3.5 shrink-0 text-warning" />
              Unsigned changes
            </p>
            <p className="mt-0.5 text-fg-muted">Made after the last signature. The signatures allow them, but no signature covers them.</p>
            <ul className="mt-2 space-y-0.5 text-fg">
              {unsigned.slice(0, 4).map((label) => (
                <li key={label}>{label}</li>
              ))}
              {unsigned.length > 4 && <li className="text-fg-muted">and {unsigned.length - 4} more</li>}
            </ul>
            {signedVersion && (
              <Button size="sm" className="mt-2.5" onClick={() => onCompare(signedVersion.number)}>
                <Columns className="size-3.5" />
                Compare with the signed version
              </Button>
            )}
          </div>
        )}

        {validation?.done && validation.renewBy && (
          <div className="rounded-xl bg-warning/10 p-3.5 text-xs">
            <p className="font-medium text-fg">
              {protectionEnded ? "Long-term protection has ended" : `Long-term protection ends on ${formatDate(validation.renewBy)}`}
            </p>
            <p className="mt-0.5 text-fg-muted">
              {protectionEnded
                ? "A certificate the signatures rely on has expired. A new document timestamp can no longer extend it, but it still protects the other signatures."
                : "Add a document timestamp before then, so the signatures can still be checked afterwards."}
            </p>
            <Button size="sm" variant="primary" className="mt-2.5" onClick={() => onAddLtv(true)}>
              Add document timestamp
            </Button>
          </div>
        )}

        {validation?.done && (signatures.length > 0 || revisions.length > 1) && (
          <div className="flex flex-wrap gap-1.5">
            {canAddLtv && (
              <Button size="sm" onClick={() => onAddLtv()} title="Embed the signers' revocation status and optionally a document timestamp, so the signatures can be checked after their certificates expire">
                <ShieldCheck className="size-3.5" />
                Add LTV
              </Button>
            )}
            {signatures.length > 0 && (
              <Button size="sm" onClick={onExport} title="Save a PDF or JSON summary of every signature">
                <Download className="size-3.5" />
                Export report
              </Button>
            )}
            {revisions.length > 1 && (
              <Button size="sm" onClick={() => onCompare(revisions[0].number)} title="Show an earlier version of the file next to the current one">
                <Columns className="size-3.5" />
                Compare versions
              </Button>
            )}
            {signatures.length > 0 && (
              <Button
                size="sm"
                onClick={onUnsign}
                disabled={!!validation.notUnsignable}
                title={validation.notUnsignable || "Save a copy that shows the signatures as plain content, no longer signed"}
              >
                <Copy className="size-3.5" />
                Remove signatures…
              </Button>
            )}
          </div>
        )}

        {signatures.length > 0 && (
          <>
            <SectionLabel>
              {signatures.length} signature{signatures.length > 1 ? "s" : ""}
            </SectionLabel>
            {signatures.map((sig) => (
              <SignatureCard key={sig.fieldName} sig={sig} revision={comparableRevision(sig, revisions)} onDetails={() => onDetails(sig.fieldName)} onGoTo={onGoTo} onCompare={onCompare} />
            ))}
          </>
        )}

        {empty.length > 0 && (
          <>
            <SectionLabel>Empty signature fields</SectionLabel>
            {empty.map((w) => (
              <EmptyFieldRow key={w.name} field={w} signable={!validation?.notSignable} onGoTo={onGoTo} onSign={onSignField} />
            ))}
          </>
        )}
      </div>
    </>
  );
}

/** Round icon holder used by signature and field rows. */
/** An empty signature field: where it is, going there, and signing it (when the document may be signed). */
export function EmptyFieldRow({ field: w, signable, onGoTo, onSign }: { field: EmptyField; signable: boolean; onGoTo: (page: number) => void; onSign: (t: SignTarget) => void }) {
  return (
    <div className="flex items-center gap-3 rounded-xl bg-surface-2 p-3">
      <IconBadge>
        <Pen className="size-4 text-fg-muted" />
      </IconBadge>
      <span className="min-w-0 flex-1" title={w.label !== w.name ? w.name : undefined}>
        <span className="block truncate font-medium">{w.label || w.name}</span>
        <span className="block text-xs text-fg-muted">{w.page ? `Page ${w.page}` : "Invisible"}</span>
      </span>
      {w.page && (
        <Button size="sm" variant="ghost" onClick={() => onGoTo(w.page!)}>
          Go to
        </Button>
      )}
      {signable && (
        <Button size="sm" onClick={() => onSign({ field: w.name, page: w.page ?? null, rect: w.rect })}>
          Sign
        </Button>
      )}
    </div>
  );
}

function IconBadge({ children }: { children: ReactNode }) {
  return <span className="inline-flex size-9 shrink-0 items-center justify-center rounded-full bg-bg ring-1 ring-line">{children}</span>;
}

function SignatureCard({
  sig,
  revision,
  onDetails,
  onGoTo,
  onCompare,
}: {
  sig: Signature;
  /** The revision the signature made, when the file changed after it. */
  revision?: Revision;
  onDetails: () => void;
  onGoTo: (page: number) => void;
  onCompare: (number: number) => void;
}) {
  return (
    <div className="rounded-xl bg-surface-2">
      <button type="button" onClick={onDetails} className="flex w-full items-start gap-3 rounded-xl p-3 text-left transition-colors hover:bg-fg/5">
        <IconBadge>
          <StatusIcon status={sig.status} className="size-4.5" />
        </IconBadge>
        <span className="min-w-0 flex-1">
          <span className="flex min-w-0 items-center gap-1.5">
            <span className="truncate font-medium">{sig.docTimestamp ? `Timestamp · ${sig.signerName}` : sig.signerName}</span>
            <QualifiedBadge level={sig.qualified.level} className="shrink-0" />
            {sig.ltv && <LtvBadge className="shrink-0" />}
          </span>
          <span className="block text-xs text-fg-muted">
            {formatDateTime(sig.signedAt)}
            {sig.signedAtSource === "timestamp" && " · timestamped"}
          </span>
          <span className="block truncate text-xs text-fg-muted">{trustText(sig)}</span>
        </span>
        <ChevronRight className="mt-2.5 size-4 shrink-0 text-fg-muted" />
      </button>
      <div className="flex items-center gap-2 border-t border-line/70 px-3 py-1.5 text-xs text-fg-muted">
        <span className="min-w-0 flex-1 truncate">
          Rev. {sig.revision} · {sig.fieldLabel || sig.fieldName}
          {sig.page ? ` · Page ${sig.page}` : " · Invisible"}
        </span>
        {revision && (
          <Button size="sm" variant="ghost" className="h-6" onClick={() => onCompare(revision.number)} title="Show the document as signed next to the current one">
            Compare
          </Button>
        )}
        {sig.page && (
          <Button size="sm" variant="ghost" className="-mr-1.5 h-6" onClick={() => onGoTo(sig.page!)}>
            Go to
          </Button>
        )}
      </div>
    </div>
  );
}
