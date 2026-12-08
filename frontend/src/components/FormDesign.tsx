import { useEffect, useState } from "react";
import type { PDFDocumentProxy } from "../pdf/pdf";
import { toPdfRect } from "../pdf/pdf";
import type { NewFormField } from "../api";
import type { FormSpot } from "../screens/useForms";
import { Dialog } from "./ui/Dialog";
import { Button, cx } from "./ui/Button";
import { Switch } from "./ui/controls";
import { FormInput } from "./ui/icons";
import { useSpotBoxes } from "./FormLayer";
import { RemoveBadge, useDragBox } from "./DragBox";

/** The kinds of field the form editor adds. */
export type FieldKind = "text" | "checkbox" | "radio" | "combo" | "list";

export const fieldKinds: { value: FieldKind; label: string }[] = [
  { value: "text", label: "Text" },
  { value: "checkbox", label: "Check box" },
  { value: "radio", label: "Radio button" },
  { value: "combo", label: "Dropdown" },
  { value: "list", label: "List" },
];

const isButton = (kind: FieldKind) => kind === "checkbox" || kind === "radio";
const isChoice = (kind: FieldKind) => kind === "combo" || kind === "list";

/** Smallest box a drag makes, in CSS pixels: boxes are small, the others wider. */
const minBox = (kind: FieldKind) => (isButton(kind) ? { width: 8, height: 8 } : { width: 24, height: 10 });

/** A box drawn on a page for a new field. */
export interface FieldBox {
  page: number;
  rect: number[];
}

interface LayerProps {
  pdf: PDFDocumentProxy;
  pageNumber: number;
  zoom: number;
  rotation: number;
  kind: FieldKind;
  /** The page's existing fields, outlined with a remove button. */
  spots: FormSpot[];
  onBox: (box: FieldBox) => void;
  onRemove: (name: string) => void;
}

/** Form editing over a page: drag a box for a new field, or remove an existing one. */
export function FormDesignLayer({ pdf, pageNumber, zoom, rotation, kind, spots, onBox, onRemove }: LayerProps) {
  const placed = useSpotBoxes(pdf, pageNumber, zoom, rotation, spots);
  const drag = useDragBox((box, start) => {
    const min = minBox(kind);
    if (box.width < min.width || box.height < min.height) {
      // A click: a box of the usual size there.
      const size = isButton(kind) ? { width: 14 * zoom, height: 14 * zoom } : { width: 180 * zoom, height: (kind === "list" ? 60 : 20) * zoom };
      box = { left: start.x, top: start.y, ...size };
    }
    toPdfRect(pdf, pageNumber, zoom, rotation, box).then((rect) => onBox({ page: pageNumber, rect }));
  });

  return (
    <div className="absolute inset-0 z-20 cursor-crosshair" {...drag.handlers}>
      {placed.map(({ spot: s, box: b }) => (
        <div key={s.key} style={b} onPointerDown={(e) => e.stopPropagation()} className="absolute rounded-[1px] border border-field-focus/70 bg-field/50" title={s.field.name}>
          <span className="pointer-events-none absolute -top-4 left-0 max-w-40 truncate rounded-sm bg-field-focus px-1 text-[10px] leading-4 text-white">{s.field.name}</span>
          <RemoveBadge title={`Remove the field “${s.field.name}”`} onClick={() => onRemove(s.field.name)} />
        </div>
      ))}
      {drag.box && <div className="pointer-events-none absolute rounded-[1px] border-2 border-field-focus bg-field/50" style={drag.box} />}
    </div>
  );
}

interface DialogProps {
  kind: FieldKind;
  box: FieldBox | null;
  /** Names in use: a new field needs another (radio buttons may join a group). */
  names: string[];
  /** The radio groups of the form, which a radio button may join. */
  groups: string[];
  onAdd: (f: NewFormField) => void;
  onClose: () => void;
}

/** Asks for a new field's name and settings. */
export function NewFieldDialog({ kind, box, names, groups, onAdd, onClose }: DialogProps) {
  const label = fieldKinds.find((k) => k.value === kind)?.label ?? "Field";
  const [name, setName] = useState("");
  const [required, setRequired] = useState(false);
  const [multiline, setMultiline] = useState(false);
  const [options, setOptions] = useState("");
  const [value, setValue] = useState("");

  // Fresh defaults for every box: the next free name ("Text 3"), the last
  // radio group (buttons are usually added one after the other).
  useEffect(() => {
    if (!box) return;
    const base = kind === "radio" ? "Group" : label;
    let n = 1;
    while (names.includes(`${base} ${n}`)) n++;
    setName(kind === "radio" && groups.length > 0 ? groups[groups.length - 1] : `${base} ${n}`);
    setRequired(false);
    setMultiline(box.rect[3] - box.rect[1] > 40);
    setValue("");
  }, [box, kind]); // eslint-disable-line react-hooks/exhaustive-deps

  const trimmed = name.trim();
  const opts = options
    .split("\n")
    .map((o) => o.trim())
    .filter(Boolean);
  const joining = kind === "radio" && groups.includes(trimmed);
  const problem =
    !trimmed
      ? "Give the field a name."
      : trimmed.includes(".")
        ? "A name cannot contain a dot."
        : names.includes(trimmed) && !joining
          ? "Another field has this name."
          : isChoice(kind) && opts.length === 0
            ? "Add at least one option."
            : kind === "radio" && !value.trim()
              ? "Give the button a value."
              : null;

  const add = () => {
    if (!box || problem) return;
    onAdd({
      kind,
      name: trimmed,
      page: box.page,
      rect: box.rect,
      multiline: kind === "text" && multiline,
      required,
      options: isChoice(kind) ? opts : [],
      export: kind === "radio" ? value.trim() : "",
    });
  };

  const input = "h-8 w-full rounded-lg border border-line bg-bg px-2 outline-none focus:border-accent";
  return (
    <Dialog
      open={box !== null}
      onClose={onClose}
      className="max-w-md"
      icon={<FormInput className="mt-0.5 size-5 text-fg-muted" />}
      title={`New ${label.toLowerCase()} field`}
      footer={
        <>
          {problem && <span className="text-xs text-fg-muted">{problem}</span>}
          <div className="ml-auto flex gap-2">
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" disabled={!!problem} onClick={add}>
              Add field
            </Button>
          </div>
        </>
      }
    >
      <form
        className="space-y-4 px-5 py-4"
        onSubmit={(e) => {
          e.preventDefault();
          add();
        }}
      >
        <label className="block space-y-1">
          <span className="text-fg-muted">{kind === "radio" ? "Group (buttons of one group exclude each other)" : "Name"}</span>
          <input autoFocus value={name} onChange={(e) => setName(e.target.value)} className={input} list={kind === "radio" ? "radio-groups" : undefined} />
          {kind === "radio" && (
            <datalist id="radio-groups">
              {groups.map((g) => (
                <option key={g} value={g} />
              ))}
            </datalist>
          )}
        </label>
        {kind === "radio" && (
          <label className="block space-y-1">
            <span className="text-fg-muted">This button's value</span>
            <input value={value} onChange={(e) => setValue(e.target.value)} placeholder="Yes" className={input} />
          </label>
        )}
        {isChoice(kind) && (
          <label className="block space-y-1">
            <span className="text-fg-muted">Options, one per line</span>
            <textarea value={options} onChange={(e) => setOptions(e.target.value)} rows={4} className={cx(input, "h-auto py-1.5")} />
          </label>
        )}
        {kind === "text" && (
          <div className="flex items-center justify-between">
            <span>Several lines</span>
            <Switch checked={multiline} onChange={setMultiline} label="Several lines" />
          </div>
        )}
        <div className="flex items-center justify-between">
          <span>Required</span>
          <Switch checked={required} onChange={setRequired} label="Required" />
        </div>
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}
