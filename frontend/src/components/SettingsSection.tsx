import type { ReactNode } from "react";
import { SectionLabel } from "./Rail";

/** A titled group of Settings rows. */
export function Section({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <div className="mb-2 flex h-7 items-center justify-between">
        <SectionLabel>{title}</SectionLabel>
        {action}
      </div>
      <div className="divide-y divide-line rounded-xl bg-surface-2">{children}</div>
    </section>
  );
}
