import { useEffect, useState } from "react";
import { settings } from "../api";
import { Button } from "./ui/Button";
import { Row, SegmentedControl } from "./ui/controls";
import { SignatureDrawing, SignaturePad, useHandSignature } from "./HandSignature";
import { Toggle } from "./SignDialog";

/** The corners a box can go in, as the reader sees the page (Go's sign.Placement corners). */
export const cornerOptions = [
  { value: "top-left", label: "↖" },
  { value: "top-right", label: "↗" },
  { value: "bottom-left", label: "↙" },
  { value: "bottom-right", label: "↘" },
];

/** Whether to initial the other pages, where, and the saved handwritten initials (Go's sign.Initials). */
export function useInitials(onError: (e: unknown) => void, initiallyOn = false) {
  const hand = useHandSignature(onError, "initials");
  // On when initials boxes were drawn: drawing them asks for initials.
  const [on, setOn] = useState(initiallyOn);
  const [corner, setCorner] = useState("bottom-right");
  useEffect(() => {
    settings.get().then((s) => s.initialsCorner && setCorner(s.initialsCorner), onError);
  }, []);
  return { ...hand, on, setOn, corner, setCorner };
}

export type InitialsState = ReturnType<typeof useInitials>;

/** The "Initial the other pages" rows of a signing dialog. */
export function InitialsOptions({ state, working, hint }: { state: InitialsState; working: boolean; hint: string }) {
  const { on, setOn, corner, setCorner, drawn, save, padOpen, setPadOpen } = state;
  return (
    <>
      <Toggle label="Initial the other pages" hint={hint} checked={on} disabled={working} onChange={setOn} />
      {on && (
        <>
          <Row label="In the corner">
            <SegmentedControl value={corner} onChange={(v) => !working && setCorner(v)} options={cornerOptions} />
          </Row>
          <Row label="Initials" hint={drawn ? "Your handwritten initials, saved on this Mac." : "Typed from the name in your certificate, until you draw them."}>
            <div className="flex items-center gap-2">
              {drawn && (
                <span className="flex h-8 w-16 items-center justify-center rounded-md bg-white ring-1 ring-line">
                  <SignatureDrawing signature={drawn} className="max-h-full max-w-full" scale={0.85} />
                </span>
              )}
              <Button size="sm" disabled={working} onClick={() => setPadOpen(true)}>
                {drawn ? "Redraw" : "Draw"}
              </Button>
            </div>
          </Row>
        </>
      )}
      <SignaturePad kind="initials" open={padOpen} onClose={() => setPadOpen(false)} onSave={save} />
    </>
  );
}
