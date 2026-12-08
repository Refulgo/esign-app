import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cx } from "./ui/Button";

/** Vertical icon rail on either side of the workspace. */
export function Rail({ children }: { children: ReactNode }) {
  return <nav className="flex w-12 shrink-0 flex-col items-center gap-1.5 pt-1 pb-3">{children}</nav>;
}

interface RailButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string;
  active?: boolean;
}

export function RailButton({ label, active, className, ...rest }: RailButtonProps) {
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      aria-pressed={active}
      className={cx(
        "no-drag inline-flex size-9 items-center [&_svg]:size-4.5 justify-center rounded-xl transition-colors",
        active ? "bg-accent text-white shadow-sm shadow-accent/30" : "text-fg-muted hover:bg-surface-2 hover:text-fg",
        className,
      )}
      {...rest}
    />
  );
}

/** Pill-shaped button group used in the document toolbar. */
export function Pill({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("flex h-9 items-center gap-0.5 rounded-xl bg-surface-2 px-1", className)}>{children}</div>;
}

export function PillDivider() {
  return <span className="mx-1 h-4 w-px bg-line" />;
}

export function PanelHeader({ title, actions }: { title: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex h-12 shrink-0 items-center gap-2 px-4">
      <h2 className="min-w-0 flex-1 truncate font-semibold">{title}</h2>
      {actions}
    </div>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return <p className="px-1 text-[11px] font-semibold tracking-wide text-fg-muted uppercase">{children}</p>;
}

/** Centered icon + title + detail, for empty panels and error states. */
export function EmptyState({ icon, title, detail, tone = "muted" }: { icon: ReactNode; title: string; detail?: ReactNode; tone?: "muted" | "error" }) {
  return (
    <div className="flex flex-col items-center px-6 pt-10 text-center">
      <span className={cx("mb-3 inline-flex size-10 items-center justify-center rounded-full", tone === "error" ? "bg-invalid/10 text-invalid" : "bg-surface-2 text-fg-muted")}>
        {icon}
      </span>
      <p className="font-medium">{title}</p>
      {detail && <p className="mt-1 max-w-md text-xs text-fg-muted">{detail}</p>}
    </div>
  );
}
