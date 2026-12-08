import type { ReactNode } from "react";
import type { CheckState, DocumentStatus, Signature, SignatureStatus } from "../../types";
import { formatDate } from "../../format";
import { cx } from "./Button";
import { CircleCheck, CircleMinus, CircleX, AlertTriangle, Info, Loader, Lock, Shield, ShieldAlert, ShieldCheck, ShieldX } from "./icons";

/** Everything that varies per document status, in one place. */
const statusMeta: Record<DocumentStatus, { text: string; color: string; soft: string; icon: typeof Shield }> = {
  valid: { text: "Valid", color: "text-valid", soft: "bg-valid/10", icon: ShieldCheck },
  unknown: { text: "Unknown", color: "text-warning", soft: "bg-warning/12", icon: ShieldAlert },
  invalid: { text: "Invalid", color: "text-invalid", soft: "bg-invalid/10", icon: ShieldX },
  unsigned: { text: "Unsigned", color: "text-fg-muted", soft: "bg-surface-2", icon: Shield },
  unchecked: { text: "Not checked", color: "text-fg-muted", soft: "bg-surface-2", icon: Shield },
  checking: { text: "Checking", color: "text-fg-muted", soft: "bg-surface-2", icon: Loader },
  locked: { text: "Locked", color: "text-fg-muted", soft: "bg-surface-2", icon: Lock },
};

/** Soft tinted background per status (summary cards, status chip). */
export const statusSoft = (s: DocumentStatus) => statusMeta[s].soft;

/** Border and tint of a signature's box drawn over the page. */
const markClass: Record<SignatureStatus, string> = {
  valid: "border-valid/70 bg-valid/8 hover:bg-valid/15",
  unknown: "border-warning/80 bg-warning/10 hover:bg-warning/20",
  invalid: "border-invalid/70 bg-invalid/8 hover:bg-invalid/15",
};
export const statusMark = (s: SignatureStatus) => markClass[s];

/** How a signature is trusted: a short line, or the long form with the source. */
export function trustText(sig: Signature, long = false): string {
  const t = sig.trust;
  if (t?.kind === "eutl")
    return long ? `EU trusted lists: ${t.detail}${t.checkedAt ? ` · lists checked ${formatDate(t.checkedAt)}` : ""}` : "Trusted via the EU trusted lists";
  if (t?.kind === "manual") return long ? `Your trusted certificates: ${t.detail}` : "Trusted manually";
  return long ? "Not trusted" : "Signer's identity is unknown";
}

export function StatusIcon({ status, className = "size-4" }: { status: DocumentStatus; className?: string }) {
  const { icon: Icon, color } = statusMeta[status];
  return (
    <span className={cx(color, status === "checking" && "inline-flex animate-spin")}>
      <Icon className={className} />
    </span>
  );
}

/** The small pill shared by the status, qualified and LTV badges. */
function Badge({ title, className, children }: { title?: string; className?: string; children: ReactNode }) {
  return (
    <span title={title} className={cx("inline-flex h-5 items-center rounded-full px-2 text-[11px] font-medium", className)}>
      {children}
    </span>
  );
}

export function StatusBadge({ status, className }: { status: DocumentStatus; className?: string }) {
  return <Badge className={cx(statusMeta[status].soft, statusMeta[status].color, className)}>{statusMeta[status].text}</Badge>;
}

const checkMeta: Record<CheckState, { color: string; icon: typeof Shield }> = {
  pass: { color: "text-valid", icon: CircleCheck },
  warn: { color: "text-warning", icon: AlertTriangle },
  fail: { color: "text-invalid", icon: CircleX },
  info: { color: "text-fg-muted", icon: Info },
  na: { color: "text-fg-muted/70", icon: CircleMinus },
};

export function CheckIcon({ state, className = "size-4" }: { state: CheckState; className?: string }) {
  const { color, icon: Icon } = checkMeta[state];
  return (
    <span className={color}>
      <Icon className={className} />
    </span>
  );
}

const levelText: Record<string, { short: string; long: string }> = {
  qes: { short: "QES", long: "Qualified electronic signature" },
  qeseal: { short: "QESeal", long: "Qualified electronic seal" },
  qc: { short: "Qualified cert", long: "Advanced signature with a qualified certificate" },
};

/** "QES" / "QESeal" / "Qualified cert" pill; nothing for other signatures. */
export function QualifiedBadge({ level, className }: { level: string; className?: string }) {
  const t = levelText[level];
  if (!t) return null;
  return (
    <Badge title={t.long} className={cx("bg-fg/8 font-semibold text-fg", className)}>
      {t.short}
    </Badge>
  );
}

export const qualifiedText = (level: string) => levelText[level]?.long ?? "";

/** "LTV" pill: the signature carries what is needed to validate it later. */
export function LtvBadge({ className }: { className?: string }) {
  return (
    <Badge
      title="Long-term validation: the signature carries the revocation data needed to validate it after its certificates expire"
      className={cx("bg-surface-2 text-fg-muted ring-1 ring-line", className)}
    >
      LTV
    </Badge>
  );
}
