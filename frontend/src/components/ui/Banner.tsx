import type { ReactNode } from "react";
import { cx } from "./Button";
import { statusSoft } from "./Status";
import { AlertTriangle } from "./icons";

/** A warning or error message in a tinted box. */
export function Banner({ tone, children }: { tone: "warn" | "error"; children: ReactNode }) {
  return (
    <div className={cx("flex gap-2 rounded-lg px-3 py-2 text-xs", tone === "error" ? cx(statusSoft("invalid"), "text-invalid") : cx(statusSoft("unknown"), "text-warning"))}>
      <AlertTriangle className="mt-px size-4 shrink-0" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}
