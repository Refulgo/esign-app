import { cx } from "./Button";

/** A password field: Enter calls onEnter. Its width is className's (w-56 by default). */
export function PasswordInput({
  value,
  onChange,
  disabled,
  onEnter,
  autoFocus,
  placeholder,
  className = "w-56",
}: {
  value: string;
  onChange: (v: string) => void;
  disabled?: boolean;
  onEnter?: () => void;
  autoFocus?: boolean;
  /** Also the field's accessible name. */
  placeholder?: string;
  className?: string;
}) {
  return (
    <input
      type="password"
      autoFocus={autoFocus}
      value={value}
      disabled={disabled}
      placeholder={placeholder}
      aria-label={placeholder}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={(e) => e.key === "Enter" && onEnter?.()}
      className={cx("h-8 rounded-lg border border-line bg-bg px-2.5 outline-none focus:border-accent", className)}
    />
  );
}
