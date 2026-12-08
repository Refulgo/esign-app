import { useState } from "react";
import { documents, type DocumentMeta, type EncryptionInfo, type Perms } from "../api";
import { Print } from "../../bindings/github.com/Refulgo/esign-app/internal/pdfcrypt/models";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner } from "./ui/Banner";
import { Checkbox, SegmentedControl, Switch } from "./ui/controls";
import { Lock } from "./ui/icons";
import { PasswordInput } from "./ui/PasswordInput";

/** Nothing allowed without the permissions password. */
const noPerms: Perms = { print: Print.PrintNone, copy: false, modify: false, assemble: false, annotate: false, fillForms: false };

/** Whether the permissions allow everything. */
const restrictsNothing = (p: Perms) => p.print === Print.PrintHigh && p.copy && p.modify && p.assemble && p.annotate && p.fillForms;

/**
 * The permissions as stored: comments include filling in forms, and
 * changing the content includes changing pages (as PDF readers read them).
 */
const normalized = (p: Perms): Perms => ({ ...p, fillForms: p.fillForms || p.annotate, assemble: p.assemble || p.modify });

/**
 * Protects a copy of the document with AES-256: a password to open it, and
 * a permissions password limiting printing, changes and copying. For a
 * protected document (opened with its permissions password), changes or
 * removes the protection, in a copy too.
 */
export function ProtectDialog({ doc, encryption, onClose, onOpened }: { doc: DocumentMeta; encryption: EncryptionInfo | null; onClose: () => void; onOpened: (m: DocumentMeta) => void }) {
  const protectedNow = !!encryption && !encryption.locked;
  const perms = encryption?.perms;
  const [mode, setMode] = useState<"change" | "remove">("change");
  const [requireOpen, setRequireOpen] = useState(encryption?.openPassword ?? true);
  const [open1, setOpen1] = useState("");
  const [open2, setOpen2] = useState("");
  const [restrict, setRestrict] = useState(!!perms && !restrictsNothing(normalized(perms)));
  const [owner1, setOwner1] = useState("");
  const [owner2, setOwner2] = useState("");
  const [allowed, setAllowed] = useState<Perms>(perms ?? noPerms);
  const allow = (change: Partial<Perms>) => setAllowed((p) => ({ ...p, ...change }));
  const shown = normalized(allowed);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const notOwner = protectedNow && !encryption!.owner;
  const remove = protectedNow && mode === "remove";
  const problem = remove
    ? null
    : !requireOpen && !restrict
      ? "Choose a password to open the document, or restrict what readers may do."
      : requireOpen && !open1
        ? "Type the password to open the document."
        : requireOpen && open1 !== open2
          ? "The passwords to open the document don't match."
          : restrict && !owner1
            ? "Type the permissions password."
            : restrict && owner1 !== owner2
              ? "The permissions passwords don't match."
              : restrict && requireOpen && owner1 === open1
                ? "The permissions password must differ from the password to open the document."
                : null;

  const run = async () => {
    if (problem || notOwner) return;
    setError(null);
    setBusy(true);
    try {
      const out = await documents.chooseProtectOutput(doc.id, remove);
      if (!out) return;
      const res = await documents.protect({
        docId: doc.id,
        outPath: out,
        openPassword: requireOpen ? open1 : "",
        permissionsPassword: restrict ? owner1 : "",
        perms: shown,
        remove,
      });
      if (res.error) return setError(res.error.message);
      if (res.doc) onOpened(res.doc);
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      className="max-w-lg"
      icon={<Lock className="mt-0.5 size-6 text-accent" />}
      title={protectedNow ? "Change protection" : "Protect with a password"}
      subtitle={doc.name}
      footer={
        <>
          <p className="flex-1 text-xs text-fg-muted">{remove ? "Saved as a copy without protection." : "Saved as a copy encrypted with AES-256."}</p>
          <Button size="sm" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={busy || !!problem || notOwner} onClick={run}>
            {remove ? "Save copy without protection…" : "Save protected copy…"}
          </Button>
        </>
      }
    >
      <div className="space-y-4 px-5 py-4 text-[13px]">
        {notOwner && <Banner tone="warn">Enter the document's permissions password (Document properties › Security) to change its protection.</Banner>}
        {protectedNow && (
          <SegmentedControl
            value={mode}
            onChange={setMode}
            options={[
              { value: "change", label: "Change protection" },
              { value: "remove", label: "Remove protection" },
            ]}
          />
        )}
        {!remove && (
          <>
            <section className="space-y-2">
              <label className="flex items-center justify-between gap-3 font-medium">
                Require a password to open the document
                <Switch checked={requireOpen} onChange={setRequireOpen} label="Require a password to open the document" />
              </label>
              {requireOpen && <Passwords a={open1} b={open2} onA={setOpen1} onB={setOpen2} autoFocus />}
            </section>
            <section className="space-y-2">
              <label className="flex items-center justify-between gap-3 font-medium">
                Restrict printing, changes and copying
                <Switch checked={restrict} onChange={setRestrict} label="Restrict printing, changes and copying" />
              </label>
              {restrict && (
                <div className="space-y-3">
                  <p className="text-xs text-fg-muted">Readers need the permissions password to do what is not allowed below. Most PDF apps respect these restrictions, but not every app does.</p>
                  <Passwords a={owner1} b={owner2} onA={setOwner1} onB={setOwner2} label="Permissions password" />
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-fg-muted">Allow without the permissions password</p>
                    <Checkbox checked={shown.print !== Print.PrintNone} onChange={(on) => allow({ print: on ? Print.PrintHigh : Print.PrintNone })} label="Printing" />
                    {shown.print !== Print.PrintNone && (
                      <Checkbox
                        className="pl-6.5"
                        checked={shown.print === Print.PrintLow}
                        onChange={(low) => allow({ print: low ? Print.PrintLow : Print.PrintHigh })}
                        label="Only at low resolution"
                      />
                    )}
                    <Checkbox checked={shown.copy} onChange={(copy) => allow({ copy })} label="Copying text or graphics" />
                    <Checkbox checked={shown.assemble} disabled={shown.modify} onChange={(assemble) => allow({ assemble })} label="Inserting, deleting or rotating pages" />
                    <Checkbox checked={shown.annotate} onChange={(annotate) => allow({ annotate })} label="Adding comments or signatures" />
                    <Checkbox checked={shown.fillForms} disabled={shown.annotate} onChange={(fillForms) => allow({ fillForms })} label="Filling in existing form fields" />
                    <Checkbox
                      className="items-start [&>input]:mt-0.5"
                      checked={shown.modify}
                      onChange={(modify) => allow({ modify })}
                      label={
                        <span>
                          Changing the content and form fields
                          <span className="block text-xs text-fg-muted">Recognizing text; adding and removing form fields, with comments allowed too.</span>
                        </span>
                      }
                    />
                  </div>
                </div>
              )}
            </section>
            {problem && (open1 || owner1) && <p className="text-xs text-warning">{problem}</p>}
          </>
        )}
        {remove && <p className="text-fg-muted">The copy opens without a password, and readers may print, change and copy it.</p>}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
    </Dialog>
  );
}

function Passwords({ a, b, onA, onB, label = "Password", autoFocus }: { a: string; b: string; onA: (v: string) => void; onB: (v: string) => void; label?: string; autoFocus?: boolean }) {
  return (
    <div className="grid grid-cols-2 gap-2">
      <PasswordInput value={a} onChange={onA} placeholder={label} autoFocus={autoFocus} className="w-full" />
      <PasswordInput value={b} onChange={onB} placeholder={`Confirm ${label.toLowerCase()}`} className="w-full" />
    </div>
  );
}
