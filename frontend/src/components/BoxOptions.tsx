import type { FormField } from "../api/forms";
import type { SignatureBox } from "../api/signing";
import { Button } from "./ui/Button";
import { Dialog } from "./ui/Dialog";
import { Checkbox, Row, SegmentedControl } from "./ui/controls";
import { cornerOptions } from "./InitialsOptions";

/** What a box for another signer carries besides its place (Go's sign.Box Name, Initials and Lock). */
export interface BoxSettings {
  name: string;
  /** Corner of every other page for the signer's initials; "" for none. */
  corner: string;
  lock: "none" | "include" | "others";
  lockFields: string[];
}

export const defaultBoxSettings: BoxSettings = { name: "", corner: "", lock: "none", lockFields: [] };

/** The sign.Box for a placed box, its settings and the initials boxes drawn for it. */
export function boxSpec(page: number, rect: number[], s: BoxSettings, drawn: { page: number; rect: number[] }[]): SignatureBox {
  return {
    page,
    rect,
    name: s.name.trim(),
    initials: s.corner || drawn.length > 0 ? { corner: s.corner, boxes: drawn } : null,
    lock: s.lock === "include" && s.lockFields.length > 0 ? { action: "Include", fields: s.lockFields } : s.lock === "others" ? { action: "AllButSignatures", fields: [] } : null,
  };
}

interface Props {
  open: boolean;
  /** How the box is shown ("Signer 2"). */
  label: string;
  settings: BoxSettings;
  /** The document's form fields, for a lock of chosen fields. */
  fields: FormField[];
  /** Pages with initials boxes drawn for this signer. */
  drawnPages: number;
  onChange: (s: BoxSettings) => void;
  onClose: () => void;
}

/** Options of a box for another signer: its name, their initials and what their signature locks. */
export function BoxOptions({ open, label, settings, fields, drawnPages, onChange, onClose }: Props) {
  const set = (patch: Partial<BoxSettings>) => onChange({ ...settings, ...patch });
  const toggleField = (name: string, on: boolean) =>
    set({ lockFields: on ? [...settings.lockFields, name] : settings.lockFields.filter((f) => f !== name) });
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={label}
      subtitle="A box for another signer"
      className="max-w-lg"
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="divide-y divide-line">
        <Row label="Field name" hint="Shown to the signer. Leave it empty for the next free “SignatureN”.">
          <input
            value={settings.name}
            onChange={(e) => set({ name: e.target.value.replace(/\./g, "") })}
            placeholder="Automatic"
            className="w-40 rounded-md border border-line bg-surface px-2 py-1 text-sm"
          />
        </Row>
        <Row
          label="Their initials"
          hint={
            (drawnPages > 0 ? `Boxes drawn on ${drawnPages} ${drawnPages === 1 ? "page" : "pages"}. ` : "") +
            "Choose a corner to put a box for their initials on every other page. Refulgo eSign fills them when they sign; other apps may leave them empty."
          }
        >
          <SegmentedControl size="sm" value={settings.corner} onChange={(corner) => set({ corner })} options={[{ value: "", label: "None" }, ...cornerOptions]} />
        </Row>
        <Row label="Their signature locks" hint="Fields locked when they sign can no longer change without breaking their signature.">
          <SegmentedControl
            size="sm"
            value={settings.lock}
            onChange={(lock) => set({ lock })}
            options={[
              { value: "none", label: "Nothing" },
              { value: "include", label: "Chosen fields" },
              { value: "others", label: "All fields" },
            ]}
          />
        </Row>
        {settings.lock === "others" && <p className="px-4 py-3 text-xs text-fg-muted">Every form field, except the signature fields, so the other signers can still sign.</p>}
        {settings.lock === "include" &&
          (fields.length === 0 ? (
            <p className="px-4 py-3 text-xs text-fg-muted">The document has no form fields.</p>
          ) : (
            <div className="scroll-thin max-h-56 space-y-1.5 overflow-y-auto px-4 py-3">
              {fields.map((f) => (
                <Checkbox key={f.name} checked={settings.lockFields.includes(f.name)} onChange={(on) => toggleField(f.name, on)} label={f.label && f.label !== f.name ? `${f.label} (${f.name})` : f.name} />
              ))}
            </div>
          ))}
      </div>
    </Dialog>
  );
}
