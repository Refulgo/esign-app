import type { Placement } from "../PageView";
import type { EmptyField, SignTarget } from "../../api";
import { Button, IconButton, cx } from "../ui/Button";
import { useFocusWrap } from "../ui/controls";
import { EmptyFieldRow } from "./SignaturesPanel";
import { Banner } from "../ui/Banner";
import { PanelHeader, SectionLabel } from "../Rail";
import { Pen, Sliders, Trash, X } from "../ui/icons";

type Mode = Placement["mode"];
type Tool = { value: Mode; label: string; hint: string };

/** Another signer's box, as the panel lists it. */
export interface SignerItem {
  id: string;
  label: string;
  page: number;
  /** Pages where their initials were placed by hand. */
  initialsPages: number;
}

interface Props {
  /** An XFA form: one of its own signature fields is clicked, no tools. */
  xfa: boolean;
  /** Empty signature fields shown on the pages. */
  shownFields: number;
  /** Every empty signature field, to sign from the list. */
  emptyFields: EmptyField[];
  /** The document may be signed (Go's reason otherwise). */
  signable: boolean;
  onSignField: (t: SignTarget) => void;
  onGoTo: (page: number) => void;
  mode: Mode;
  onMode: (m: Mode) => void;
  /** Changes when the tools should take the focus (⌘E, Tab). */
  focusKey: number;
  signers: SignerItem[];
  /** Whose initials the "Their initials" tool places. */
  owner: string | null;
  onOwner: (id: string) => void;
  onEditSigner: (id: string) => void;
  onRemoveSigner: (id: string) => void;
  /** Pages with your initials placed by hand. */
  initialsPages: number;
  /** The document is signed already: boxes added show as a change. */
  signed: boolean;
  /** Adds the boxes for others to the document's unsaved state. */
  onAddBoxes: () => void;
  onCancel: () => void;
}

/** Placement mode's tools, in the right panel: what a drag on the page places, the boxes placed for others, and adding them without signing. */
export function PlacementPanel(p: Props) {
  const tools: Tool[] = [
    {
      value: "me",
      label: "My signature",
      hint: `Drag a box where your signature goes${p.shownFields > 0 ? ", or click an empty signature field" : ""}.`,
    },
    { value: "initials", label: "My initials", hint: "Drag where your initials go on a page. Pages without a box get them in the corner you choose when signing." },
    { value: "other", label: "Box for another signer", hint: "Drag boxes where others will sign. Click one for its name, initials and lock." },
    ...(p.signers.length > 0
      ? [{ value: "otherInitials" as const, label: "Their initials", hint: "Drag where a signer's initials go on a page. They are filled in when they sign in Refulgo eSign." }]
      : []),
  ];
  return (
    <>
      <PanelHeader
        title="Sign"
        actions={
          <IconButton label="Cancel (Esc)" className="size-7" onClick={p.onCancel}>
            <X className="size-4" />
          </IconButton>
        }
      />
      <div className="scroll-thin min-h-0 flex-1 space-y-4 overflow-y-auto px-3 pb-4 text-xs">
        {p.xfa ? (
          <p className="px-1 text-fg-muted">
            {p.shownFields > 0
              ? "This is an XFA form: click the signature field you sign, or pick it below."
              : p.emptyFields.length > 0
                ? "This is an XFA form: pick the signature field you sign below."
                : "This XFA form has no empty signature field left."}
          </p>
        ) : (
          <>
            <div className="space-y-1.5">
              <SectionLabel>What you place</SectionLabel>
              <ToolList tools={tools} value={p.mode} onChange={p.onMode} focusKey={p.focusKey} />
              {p.mode === "otherInitials" && p.signers.length > 1 && (
                <label className="flex items-center gap-2 px-1 pt-1">
                  <span className="text-fg-muted">Whose initials</span>
                  <select
                    value={p.owner ?? ""}
                    onChange={(e) => p.onOwner(e.target.value)}
                    className="min-w-0 flex-1 rounded-md border border-line bg-surface px-1.5 py-1 text-xs"
                  >
                    {p.signers.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {p.initialsPages > 0 && (
                <p className="px-1 text-fg-muted">
                  Your initials are placed on {p.initialsPages} {p.initialsPages === 1 ? "page" : "pages"}.
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <SectionLabel>Boxes for other signers</SectionLabel>
              {p.signers.length === 0 ? (
                <p className="px-1 text-fg-muted">None yet. Pick "Box for another signer" and drag where they sign.</p>
              ) : (
                <>
                  <ul className="space-y-1">
                    {p.signers.map((s) => (
                      <li key={s.id} className="flex items-center gap-2 rounded-lg bg-surface-2 py-1 pr-1 pl-2.5">
                        <Pen className="size-3.5 shrink-0 text-fg-muted" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-medium text-fg">{s.label}</span>
                          <span className="block text-fg-muted">
                            Page {s.page}
                            {s.initialsPages > 0 && ` · initials on ${s.initialsPages} ${s.initialsPages === 1 ? "page" : "pages"}`}
                          </span>
                        </span>
                        <IconButton label="Options" tone="onMuted" className="size-6" onClick={() => p.onEditSigner(s.id)}>
                          <Sliders className="size-3.5" />
                        </IconButton>
                        <IconButton label="Remove" tone="onMuted" className="size-6" onClick={() => p.onRemoveSigner(s.id)}>
                          <Trash className="size-3.5" />
                        </IconButton>
                      </li>
                    ))}
                  </ul>
                  {p.signed && <Banner tone="warn">Added after signing, boxes show as a change in the existing signatures.</Banner>}
                  <p className="px-1 text-fg-muted">
                    They are added with your signature. To add them without signing, add them to the document, then save it (⌘S) or save it as a new file (⇧⌘S).
                  </p>
                  <Button size="sm" onClick={p.onAddBoxes}>
                    Add boxes
                  </Button>
                </>
              )}
            </div>
          </>
        )}
        {p.emptyFields.length > 0 && (
          <div className="space-y-1.5">
            <SectionLabel>Empty signature fields</SectionLabel>
            {p.emptyFields.map((f) => (
              <EmptyFieldRow key={f.name} field={f} signable={p.signable} onGoTo={p.onGoTo} onSign={p.onSignField} />
            ))}
          </div>
        )}
        <p className="px-1 text-fg-muted">{p.xfa ? "Esc cancels." : "Tab switches tools, Enter picks one, Esc cancels."}</p>
      </div>
    </>
  );
}

/** The placement tools, one per row, with SegmentedControl's keyboard focus (useFocusWrap). */
function ToolList({ tools, value, onChange, focusKey }: { tools: Tool[]; value: Mode; onChange: (m: Mode) => void; focusKey: number }) {
  const { root, onKeyDown } = useFocusWrap(focusKey);
  return (
    <div ref={root} onKeyDown={onKeyDown} className="space-y-1">
      {tools.map((t) => (
        <button
          key={t.value}
          type="button"
          aria-pressed={value === t.value}
          onClick={() => onChange(t.value)}
          className={cx(
            "block w-full rounded-lg px-2.5 py-2 text-left transition-colors",
            value === t.value ? "bg-accent/8 ring-1 ring-accent/40" : "hover:bg-surface-2",
          )}
        >
          <span className={cx("block font-medium", value === t.value ? "text-fg" : "text-fg-muted")}>{t.label}</span>
          {value === t.value && <span className="mt-0.5 block text-fg-muted">{t.hint}</span>}
        </button>
      ))}
    </div>
  );
}
