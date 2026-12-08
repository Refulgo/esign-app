import { useMemo, useState } from "react";
import type { CSSProperties } from "react";
import type { BoxRect, PDFDocumentProxy } from "../pdf/pdf";
import { useViewportRects } from "../pdf/pdf";
import type { FormField } from "../api";
import { missingValue, type FormSpot, type Forms } from "../screens/useForms";
import { cx } from "./ui/Button";

interface Props {
  pdf: PDFDocumentProxy;
  pageNumber: number;
  zoom: number;
  rotation: number;
  spots: FormSpot[];
  forms: Forms;
}

/**
 * Controls over a page's form fields. The page draws each field's value
 * (its appearance, written by Go); a control shows its own text only while
 * it is being typed into or its value is not in the document yet.
 */
export function FormLayer({ pdf, pageNumber, zoom, rotation, spots, forms }: Props) {
  const placed = useSpotBoxes(pdf, pageNumber, zoom, rotation, spots);
  return (
    <div data-form-layer className="pointer-events-none absolute inset-0 z-[5]">
      {placed.map(({ spot, box }) => (
        <Control key={spot.key} spot={spot} forms={forms} zoom={zoom} style={{ left: box.left, top: box.top, width: box.width, height: box.height }} />
      ))}
    </div>
  );
}

/** Where a page's form widgets are in the view. */
export function useSpotBoxes(pdf: PDFDocumentProxy, pageNumber: number, zoom: number, rotation: number, spots: FormSpot[]) {
  const rects = useMemo(() => spots.map((s) => s.rect), [spots]);
  const boxes = useViewportRects(pdf, pageNumber, zoom, rotation, rects);
  // Boxes lag one render behind a change of spots.
  return boxes.flatMap((box: BoxRect, i) => (spots[i] ? [{ spot: spots[i], box }] : []));
}

function Control({ spot, forms, zoom, style }: { spot: FormSpot; forms: Forms; zoom: number; style: CSSProperties }) {
  const { field } = spot;
  const [focused, setFocused] = useState(false);
  const value = forms.valueOf(field);
  const pending = forms.pendingFor(field);
  const disabled = field.readOnly || field.locked;
  const title = tooltip(field);
  const height = Number(style.height) || 0;
  // Required and still empty: outlined in red, as Acrobat highlights them.
  const missing = missingValue(field, value);
  const base = cx(
    "pointer-events-auto absolute m-0 rounded-[1px] border-0 p-0 outline-none",
    disabled ? "cursor-not-allowed" : cx("focus:ring-2 focus:ring-field-focus", forms.highlight === false ? "hover:bg-field/40" : "bg-field/55 hover:bg-field/80"),
    missing && "ring-[1.5px] ring-invalid",
  );

  if (field.kind === "checkbox" || field.kind === "radio") {
    const on = value === spot.on;
    const next = on ? (field.kind === "radio" ? spot.on : "Off") : spot.on;
    return (
      <button
        type="button"
        role={field.kind === "radio" ? "radio" : "checkbox"}
        aria-checked={on}
        aria-label={field.label}
        title={title}
        disabled={disabled}
        style={style}
        className={cx(base, "flex items-center justify-center", pending && "bg-white text-black")}
        onClick={() => forms.commit(field.name, next)}
      >
        {pending && on && <span style={{ fontSize: Math.max(height * 0.75, 6) }}>{field.kind === "radio" ? "●" : "✓"}</span>}
      </button>
    );
  }

  // Text shows over the page's drawing only while it is not the document's.
  const visible = focused || pending;
  const size = field.fontSize > 0 ? field.fontSize * zoom : field.multiline ? Math.min(12 * zoom, height * 0.8) : Math.max(Math.min(height * 0.7, 14 * zoom), 6);
  const textStyle: CSSProperties = {
    ...style,
    fontSize: size,
    fontFamily: "Helvetica, Arial, sans-serif",
    textAlign: (["left", "center", "right"] as const)[field.align] ?? "left",
    paddingLeft: 2 * zoom,
    paddingRight: 2 * zoom,
    letterSpacing: field.comb ? `${Math.max(Number(style.width) / field.maxLen - size * 0.6, 0)}px` : undefined,
  };
  const textClass = cx(base, visible ? "bg-white text-black caret-black" : "text-transparent caret-transparent");
  const events = {
    title,
    disabled,
    "aria-label": field.label,
    onFocus: () => setFocused(true),
    onBlur: () => {
      setFocused(false);
      forms.commit(field.name);
    },
  };

  if (field.kind === "combo" || field.kind === "list") {
    const known = field.options?.some((o) => o.value === value);
    return (
      <select
        {...events}
        style={textStyle}
        className={cx(textClass, "appearance-none")}
        size={field.kind === "list" ? Math.max(2, field.options?.length ?? 0) : undefined}
        value={value}
        onChange={(e) => forms.commit(field.name, e.target.value)}
      >
        {!known && <option value={value}>{value}</option>}
        {(field.options ?? []).map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    );
  }

  if (field.multiline) {
    return (
      <textarea
        {...events}
        style={{ ...textStyle, resize: "none", lineHeight: 1.15 }}
        className={cx(textClass, "scroll-thin")}
        maxLength={field.maxLen > 0 ? field.maxLen : undefined}
        value={value}
        onChange={(e) => forms.type(field.name, e.target.value)}
      />
    );
  }
  return (
    <input
      {...events}
      type="text"
      style={textStyle}
      className={textClass}
      maxLength={field.maxLen > 0 ? field.maxLen : undefined}
      value={value}
      onChange={(e) => forms.type(field.name, e.target.value)}
      onKeyDown={(e) => {
        if (e.key === "Enter") e.currentTarget.blur();
        if (e.key === "Escape") {
          e.stopPropagation();
          forms.type(field.name, field.value);
          e.currentTarget.blur();
        }
      }}
    />
  );
}

function tooltip(f: FormField): string {
  if (f.locked) return `${f.label}: locked by a signature`;
  if (f.readOnly) return `${f.label}: read-only`;
  return f.required ? `${f.label} (required)` : f.label;
}
