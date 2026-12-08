import { useState, type ReactNode } from "react";
import type { Certificate, Revision, Revocation, Signature } from "../types";
import { comparableRevision, revisionLabel, trust } from "../api";
import { errorMessage, formatDate, formatDateTime } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, cx } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { CheckIcon, LtvBadge, QualifiedBadge, StatusBadge, StatusIcon, qualifiedText, trustText } from "./ui/Status";
import { Award, ShieldCheck } from "./ui/icons";

interface Props {
  docId: string;
  signature: Signature | null;
  /** The file's revisions (Go's pdfsig.History). */
  revisions: Revision[];
  onClose: () => void;
  /** Compares revision `number` of the file with the current document. */
  onCompare: (number: number) => void;
}

/** Why a signature stays verifiable until its protectedUntil (Go's Signature.ProtectedBy). */
const protectionText: Record<string, string> = {
  "document-timestamp": "the newest document timestamp's authority certificate expires then",
  timestamp: "its timestamp authority's certificate expires then; add a document timestamp before",
  certificate: "its certificates expire then; add a document timestamp before",
};

export function SignatureDetails({ docId, signature, revisions, onClose, onCompare }: Props) {
  const [certIndex, setCertIndex] = useState<number | null>(null);
  const [confirm, setConfirm] = useState(false);

  if (!signature) return null;
  const chain = signature.chain;
  // When the signer is not trusted, start on the certificate one would trust:
  // the signer's issuing CA rather than the signer's own certificate.
  const defaultIndex = signature.status === "unknown" && !signature.trust && chain.length > 1 ? chain.length - 2 : chain.length - 1;
  const selected: Certificate | undefined = chain[certIndex ?? defaultIndex];
  const close = () => {
    setCertIndex(null);
    setConfirm(false);
    onClose();
  };
  const signedRevision = comparableRevision(signature, revisions);
  const canTrust = signature.status !== "invalid" && !signature.trust && selected && !selected.trusted;

  return (
    <>
      <Dialog
        open
        onClose={close}
        icon={<StatusIcon status={signature.status} className="mt-0.5 size-6" />}
        title={
          <span className="flex items-center gap-2">
            Signature details <StatusBadge status={signature.status} />
            <QualifiedBadge level={signature.qualified.level} />
            {signature.ltv && <LtvBadge />}
          </span>
        }
        subtitle={`Rev. ${signature.revision} · Signed by ${signature.signerName}${signature.signerEmail ? ` <${signature.signerEmail}>` : ""}`}
        footer={
          <>
            {canTrust && (
              <Button size="sm" variant="ghost" onClick={() => setConfirm(true)}>
                <ShieldCheck className="size-3.5" />
                Trust this certificate
              </Button>
            )}
            <div className="flex-1" />
            {signedRevision && (
              <Button size="sm" onClick={() => onCompare(signedRevision.number)}>
                Compare with current
              </Button>
            )}
            <Button size="sm" variant="primary" onClick={close}>
              Done
            </Button>
          </>
        }
      >
        <section className="px-5 py-4">
          <SectionTitle>Validation</SectionTitle>
          <ul className="divide-y divide-line rounded-lg border border-line">
            {signature.checks.map((c) => (
              <li key={c.id} className="flex items-start gap-3 px-3 py-2.5">
                <CheckIcon state={c.state} className="mt-px size-4" />
                <div className="min-w-0">
                  <p className="font-medium">{c.label}</p>
                  <p className="text-xs text-fg-muted select-text">{c.detail}</p>
                </div>
              </li>
            ))}
          </ul>

          <dl className="mt-4 grid grid-cols-[120px_1fr] gap-x-4 gap-y-1.5 text-xs">
            <Meta label="Signing time">
              {formatDateTime(signature.signedAt)}
              <span className="text-fg-muted">{signature.signedAtSource === "timestamp" ? " · from the timestamp" : " · signer's computer clock"}</span>
            </Meta>
            <Meta label="Timestamp">
              {signature.timestamp
                ? `${formatDateTime(signature.timestamp.time)} · ${signature.timestamp.authority}${signature.timestamp.qualified ? " · qualified" : signature.timestamp.trusted ? "" : " (not trusted)"}`
                : "None"}
            </Meta>
            <Meta label="Verified as of">
              {formatDateTime(signature.validationTime)}
              <span className="text-fg-muted"> · {validationTimeText[signature.validationTimeSource]}</span>
            </Meta>
            <Meta label="Trusted via">{trustText(signature, true)}</Meta>
            <Meta label="Qualification">{qualificationText(signature)}</Meta>
            {signature.reason && <Meta label="Reason">{signature.reason}</Meta>}
            {signature.location && <Meta label="Location">{signature.location}</Meta>}
            {signature.contactInfo && <Meta label="Contact">{signature.contactInfo}</Meta>}
            <Meta label="Field">
              <span title={signature.fieldLabel && signature.fieldLabel !== signature.fieldName ? signature.fieldName : undefined}>{signature.fieldLabel || signature.fieldName}</span>
              <span className="text-fg-muted">{signature.page ? ` · page ${signature.page}` : " · invisible"} · {signature.subFilter}</span>
            </Meta>
            {signature.expiresAt && !signature.ltv && <Meta label="Verifiable until">{formatDate(signature.expiresAt)}</Meta>}
            {signature.ltv && signature.protectedUntil && (
              <Meta label="Protected until">
                {formatDate(signature.protectedUntil)}
                <span className="text-fg-muted"> · {protectionText[signature.protectedBy] ?? ""}</span>
              </Meta>
            )}
          </dl>
        </section>

        {signature.changes.length > 0 && (
          <section className="border-t border-line px-5 py-4">
            <SectionTitle>Modifications after signing</SectionTitle>
            <ul className="divide-y divide-line rounded-lg border border-line">
              {signature.changes.map((c, i) => (
                <li key={i} className="flex items-start gap-3 px-3 py-2">
                  <CheckIcon state={c.allowed ? "info" : c.forbidden ? "fail" : "warn"} className="mt-px size-4" />
                  <p className="min-w-0 flex-1">{c.label}</p>
                  <span className="shrink-0 text-xs text-fg-muted">{revisionLabel(revisions, c.revision)}</span>
                </li>
              ))}
            </ul>
          </section>
        )}

        {chain.length > 0 && selected && (
          <section className="border-t border-line px-5 py-4">
            <SectionTitle>Certificate</SectionTitle>
            <div className="grid grid-cols-[220px_1fr] overflow-hidden rounded-lg border border-line">
              <ol className="border-r border-line bg-surface p-2">
                {chain.map((c, i) => {
                  const active = c === selected;
                  return (
                    <li key={c.sha256}>
                      <button
                        type="button"
                        onClick={() => setCertIndex(i)}
                        style={{ paddingLeft: 8 + i * 14 }}
                        className={cx(
                          "flex w-full items-center gap-2 rounded-md py-1.5 pr-2 text-left text-xs transition-colors",
                          active ? "bg-accent/10 text-fg" : "text-fg-muted hover:bg-surface-2 hover:text-fg",
                        )}
                      >
                        <span className={c.trusted ? "text-valid" : active ? "text-accent" : ""}>
                          {c.trusted ? <ShieldCheck className="size-3.5" /> : <Award className="size-3.5" />}
                        </span>
                        <span className="truncate">{c.commonName}</span>
                      </button>
                    </li>
                  );
                })}
              </ol>
              <CertificateFields cert={selected} />
            </div>
          </section>
        )}
      </Dialog>

      {confirm && selected && <TrustConfirm docId={docId} cert={selected} onClose={() => setConfirm(false)} />}
    </>
  );
}

function TrustConfirm({ docId, cert, onClose }: { docId: string; cert: Certificate; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const confirm = async () => {
    setBusy(true);
    try {
      await trust.trustCertificate(docId, cert.sha256);
      onClose();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      className="max-w-md"
      icon={<ShieldCheck className="mt-0.5 size-6 text-accent" />}
      title="Trust this certificate?"
      footer={
        <>
          <div className="flex-1" />
          <Button size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={busy} onClick={confirm}>
            Trust certificate
          </Button>
        </>
      }
    >
      <div className="space-y-3 px-5 py-4 text-[13px]">
        <p>
          Refulgo eSign will treat every signature whose certificate chains to <span className="font-medium">{cert.commonName}</span> as coming
          from a known signer.
        </p>
        <Banner tone="warn">
          Trusting a certificate here does not check who the signer really is. It only makes this app accept signatures made with it: confirm who
          the signer is some other way first.
        </Banner>
        <p className="text-fg-muted">
          Only continue if you know who operates this {cert.role === "leaf" ? "certificate" : "certificate authority"}. You can remove it later in
          Settings.
        </p>
        <dl className="grid grid-cols-[80px_1fr] gap-x-3 gap-y-1 rounded-lg bg-surface-2 p-3 text-xs">
          <Meta label="Issued by">{cert.issuer}</Meta>
          <Meta label="Valid">
            {formatDate(cert.validFrom)} – {formatDate(cert.validTo)}
          </Meta>
          <Meta label="SHA-256">
            <span className="font-mono text-[11px] break-all">{cert.sha256}</span>
          </Meta>
        </dl>
        {error && <p className="text-xs text-invalid">{error}</p>}
      </div>
    </Dialog>
  );
}

function CertificateFields({ cert }: { cert: Certificate }) {
  return (
    <dl className="grid grid-cols-[110px_1fr] content-start gap-x-4 gap-y-1.5 p-4 text-xs">
      <Meta label="Subject">
        {cert.commonName}
        {cert.organization && <span className="text-fg-muted"> · {cert.organization}</span>}
      </Meta>
      {cert.email && <Meta label="Email">{cert.email}</Meta>}
      <Meta label="Issued by">{cert.issuer}</Meta>
      <Meta label="Valid">
        {formatDate(cert.validFrom)} – {formatDate(cert.validTo)}
      </Meta>
      <Meta label="Algorithm">{cert.algorithm}</Meta>
      {cert.keyUsage.length > 0 && <Meta label="Key usage">{cert.keyUsage.join(", ")}</Meta>}
      <Meta label="Serial">
        <span className="font-mono text-[11px] break-all">{cert.serial}</span>
      </Meta>
      <Meta label="SHA-256">
        <span className="font-mono text-[11px] break-all">{cert.sha256}</span>
      </Meta>
      {cert.trusted && (
        <Meta label="Trust">
          <span className="text-valid">Trust anchor</span>
        </Meta>
      )}
      {cert.revocation && <Meta label="Revocation">{revocationText(cert.revocation)}</Meta>}
    </dl>
  );
}

const validationTimeText: Record<Signature["validationTimeSource"], string> = {
  timestamp: "from the trusted timestamp",
  "signing-time": "the signing time the signer claims",
  current: "the current time",
};

function qualificationText(sig: Signature) {
  const q = sig.qualified;
  if (!q.level) return q.detail || "Not qualified";
  const parts = [qualifiedText(q.level)];
  if (q.qscd) parts.push("key on a qualified device (QSCD)");
  parts.push(`issued by ${q.service} (${q.country})${q.since ? `, qualified since ${formatDate(q.since)}` : ""}`);
  return parts.join(" · ");
}

const sourceText: Record<string, string> = { cms: "embedded in the signature", dss: "stored in the document", online: "checked online" };

function revocationText(r: Revocation) {
  const ev = r.evidence;
  const via = ev ? ` · ${ev.method.toUpperCase()} from ${ev.responder}, ${sourceText[ev.source] ?? ev.source}, ${formatDate(ev.thisUpdate)}` : "";
  switch (r.status) {
    case "good":
      return `Not revoked${via}`;
    case "revoked":
      return `Revoked on ${formatDateTime(r.revokedAt)}${via}`;
    case "unknown":
      return `Unknown to its certificate authority${via}`;
  }
  return `Not checked: ${r.detail || "no revocation data"}`;
}

function SectionTitle({ children }: { children: ReactNode }) {
  return <h3 className="mb-2 text-[11px] font-semibold tracking-wide text-fg-muted uppercase">{children}</h3>;
}

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 select-text">{children}</dd>
    </>
  );
}
