import type { ButtonHTMLAttributes } from "react";

type Variant = "primary" | "secondary" | "ghost" | "danger";
type Size = "sm" | "md";

const variants: Record<Variant, string> = {
  primary: "bg-accent text-white hover:bg-accent-hover active:brightness-95",
  secondary: "border border-line bg-bg text-fg hover:bg-surface-2",
  ghost: "text-fg hover:bg-surface-2",
  danger: "text-invalid hover:bg-invalid/10",
};

const sizes: Record<Size, string> = {
  sm: "h-7 px-2.5 text-xs gap-1.5",
  md: "h-8 px-3 text-[13px] gap-2",
};

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
}

export function Button({ variant = "secondary", size = "md", className, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      className={cx(
        "no-drag inline-flex shrink-0 items-center justify-center rounded-lg font-medium whitespace-nowrap transition-colors disabled:opacity-40",
        variants[variant],
        sizes[size],
        className,
      )}
      {...rest}
    />
  );
}

interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string;
  active?: boolean;
  /** "onMuted" for buttons placed on a surface-2 background (toolbar pills). */
  tone?: "default" | "onMuted";
}

export function IconButton({ label, active, tone = "default", className, ...rest }: IconButtonProps) {
  const hl = tone === "onMuted" ? "bg-bg text-fg" : "bg-surface-2 text-fg";
  const hover = tone === "onMuted" ? "hover:bg-bg hover:text-fg" : "hover:bg-surface-2 hover:text-fg";
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      aria-pressed={active}
      className={cx(
        "no-drag inline-flex size-7 shrink-0 items-center justify-center rounded-lg transition-colors disabled:pointer-events-none disabled:opacity-35",
        active ? hl : cx("text-fg-muted", hover),
        className,
      )}
      {...rest}
    />
  );
}
