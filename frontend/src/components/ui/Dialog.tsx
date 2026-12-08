import { useEffect, useRef, type ReactNode } from "react";
import { IconButton, cx } from "./Button";
import { X } from "./icons";

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
  className?: string;
}

/** Open dialogs, innermost last: Escape closes only the top one. */
const openDialogs: object[] = [];

/** Whether a dialog is open: window-level shortcuts stand down while one is. */
export const dialogOpen = () => openDialogs.length > 0;

/** Whether a key event comes from a text field, where window-level shortcuts must not act. */
export const typingIn = (e: KeyboardEvent) => isTextField(e.target);

/** Whether el takes typing (a field, a list, editable text). */
export const isTextField = (el: EventTarget | null) => {
  const t = el as HTMLElement | null;
  return !!t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
};

/** Calls onEscape on Escape while `enabled`, unless a dialog (which takes Escape itself) is open. */
export function useEscape(onEscape: () => void, enabled = true) {
  const cb = useRef(onEscape);
  cb.current = onEscape;
  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && !dialogOpen() && cb.current();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [enabled]);
}

export function Dialog({ open, onClose, title, subtitle, icon, footer, children, className }: DialogProps) {
  // Through a ref: callers pass new functions each render, and re-running
  // the effect would move this dialog to the top of the stack.
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    if (!open) return;
    const token = close; // one per dialog instance
    openDialogs.push(token);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && openDialogs[openDialogs.length - 1] === token && close.current();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      openDialogs.splice(openDialogs.indexOf(token), 1);
    };
  }, [open]);

  if (!open) return null;

  return (
    <div className="no-drag fixed inset-0 z-50 flex items-center justify-center p-6">
      <div className="absolute inset-0 bg-black/30 backdrop-blur-[2px] dark:bg-black/60" onClick={onClose} />
      <div
        role="dialog"
        aria-modal="true"
        className={cx(
          "relative flex max-h-full w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-line bg-bg shadow-2xl shadow-black/20",
          className,
        )}
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          {icon}
          <div className="min-w-0 flex-1">
            <h2 className="text-[15px] font-semibold">{title}</h2>
            {subtitle && <p className="mt-0.5 truncate text-fg-muted">{subtitle}</p>}
          </div>
          <IconButton label="Close" onClick={onClose}>
            <X />
          </IconButton>
        </header>
        <div className="scroll-thin min-h-0 flex-1 overflow-y-auto">{children}</div>
        {footer && <footer className="flex items-center gap-2 border-t border-line bg-surface px-5 py-3">{footer}</footer>}
      </div>
    </div>
  );
}
