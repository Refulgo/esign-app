import { useEffect, useRef, type KeyboardEvent, type ReactNode } from "react";
import { cx } from "./Button";

interface Option<T extends string> {
  value: T;
  label: ReactNode;
}

/** Underlined tab strip. */
export function Tabs<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: Option<T>[] }) {
  return (
    <div role="tablist" className="flex gap-4 border-b border-line px-4">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          type="button"
          aria-selected={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "relative -mb-px flex h-10 items-center gap-1.5 border-b-2 text-[13px] font-medium transition-colors",
            value === o.value ? "border-accent text-fg" : "border-transparent text-fg-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/**
 * Keyboard focus for a group of option buttons (the one chosen has
 * aria-pressed): with `focusKey`, each new key focuses the chosen one, and
 * Tab/Shift+Tab then wrap around the buttons instead of leaving the group.
 * Put `root` and `onKeyDown` on the group's element.
 */
export function useFocusWrap(focusKey?: number) {
  const root = useRef<HTMLDivElement>(null);
  const buttons = () => Array.from(root.current?.querySelectorAll("button") ?? []);
  useEffect(() => {
    if (focusKey) buttons().find((b) => b.getAttribute("aria-pressed") === "true")?.focus();
  }, [focusKey]);
  const onKeyDown = (e: KeyboardEvent) => {
    if (focusKey === undefined || e.key !== "Tab") return;
    const all = buttons();
    e.preventDefault();
    all[(all.indexOf(e.target as HTMLButtonElement) + (e.shiftKey ? -1 : 1) + all.length) % all.length].focus();
  };
  return { root, onKeyDown };
}

/**
 * Pill-style segmented control. With `focusKey`, each new key focuses the
 * selected option, and Tab/Shift+Tab then wrap around the options (Enter picks
 * one, as on any button) instead of leaving the control.
 */
export function SegmentedControl<T extends string>({
  value,
  onChange,
  options,
  size = "md",
  focusKey,
}: {
  value: T;
  onChange: (v: T) => void;
  options: Option<T>[];
  size?: "sm" | "md";
  focusKey?: number;
}) {
  const { root, onKeyDown } = useFocusWrap(focusKey);
  return (
    <div ref={root} onKeyDown={onKeyDown} className="no-drag inline-flex rounded-lg bg-surface-2 p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          aria-pressed={value === o.value}
          className={cx(
            "inline-flex items-center gap-1.5 rounded-md font-medium transition-colors",
            size === "sm" ? "h-6 px-2 text-[11px]" : "h-7 px-3 text-xs",
            value === o.value ? "bg-bg text-fg shadow-xs ring-1 ring-line" : "text-fg-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** A check box with its label, as macOS lays them out in a list. */
export function Checkbox({ checked, onChange, label, disabled, className }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean; className?: string }) {
  return (
    <label className={cx("flex items-center gap-2.5", disabled ? "text-fg-muted" : "cursor-pointer", className)}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="size-4 shrink-0 accent-accent" />
      {label}
    </label>
  );
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors",
        checked ? "bg-accent" : "bg-line",
      )}
    >
      <span
        className={cx(
          "inline-block size-4 rounded-full bg-white shadow-sm transition-transform",
          checked ? "translate-x-4.5" : "translate-x-0.5",
        )}
      />
    </button>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-line bg-surface px-1 font-sans text-[11px] text-fg-muted">
      {children}
    </kbd>
  );
}

/** A settings-style row: a label with an optional hint on the left, the control on the right. */
export function Row({ label, hint, disabled, children }: { label: string; hint?: string; disabled?: boolean; children: ReactNode }) {
  return (
    <div className={cx("flex items-center gap-6 px-4 py-3", disabled && "opacity-60")}>
      <div className="min-w-0 flex-1">
        <p className="font-medium">{label}</p>
        {hint && <p className="mt-0.5 text-xs text-fg-muted">{hint}</p>}
      </div>
      {children}
    </div>
  );
}
