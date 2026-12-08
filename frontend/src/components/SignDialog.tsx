import { useEffect, useRef, useState, type ReactNode } from "react";
import { PasswordInput } from "./ui/PasswordInput";
import { documents, onSigningProgress, settings, signing, type SignatureBox, type DocumentMeta, type HandSignature, type SignResult, type SignTarget, type SigningStep } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, cx } from "./ui/Button";
import { Row, Switch } from "./ui/controls";
import { Banner } from "./ui/Banner";
import { NotRecorded } from "./HistoryNote";
import { CircleCheck, Loader, Mail, Pen, Share } from "./ui/icons";
import { SignatureDrawing, SignaturePad, useHandSignature } from "./HandSignature";
import { IdentityPicker, useIdentities } from "./IdentityPicker";
import { InitialsOptions, useInitials } from "./InitialsOptions";
import type { EmptyField } from "../api/validation";

interface Props {
  doc: DocumentMeta;
  target: SignTarget | null;
  /** Empty signature boxes for other signers, added with this signature. */
  boxes: SignatureBox[];
  /** Initials boxes drawn by hand, one per page (the other pages use the corner). */
  initialsBoxes: { page: number; rect: number[] }[];
  /** The document has no signature yet, so this one may certify it. */
  canCertify: boolean;
  /** The document is an XFA form: an approval signature in one of its fields, no initials. */
  xfa?: boolean;
  /** The document's empty signature fields (Go's validation state): their initials boxes and lock, prepared for their signer. */
  emptyFields: EmptyField[];
  /** Form fields marked required and still empty: signing is not refused, but they are named first. */
  missingRequired?: { label: string; page: number }[];
  /** Closes the dialog and shows a field's page. */
  onShowField?: (page: number) => void;
  onClose: () => void;
  /** The signed copy was saved and opened. */
  onSigned: (meta: DocumentMeta) => void;
}

/** The signature types, by DocMDP permission (0: approval), with when to use each. */
export const signatureTypes = [
  {
    label: "Approval",
    hint: "To agree to or approve the document, alone or as one of several signers. Others can still fill in forms, comment and sign after you.",
  },
  {
    label: "Certify: no changes allowed",
    hint: "As the author of a final document nobody else signs, such as a certificate, report or statement. Any later change, another signature included, breaks it.",
  },
  {
    label: "Certify: form filling and signing",
    hint: "As the author of a form or contract others complete: they may fill in its fields and sign its empty signature boxes, nothing else.",
  },
  {
    label: "Certify: form filling, signing and comments",
    hint: "As above, and reviewers may also add comments.",
  },
];

export const stepText: Record<SigningStep, string> = {
  signing: "Signing… (your token may ask for its PIN)",
  "validation-data": "Adding validation data…",
  timestamp: "Adding a document timestamp…",
  saving: "Saving the signed copy…",
};

type Failure = NonNullable<SignResult["error"]>;

/** A signature's details, starting from the defaults in Settings. */
export function useSigningDefaults(onError: (e: unknown) => void) {
  const [tsaUrl, setTsaUrl] = useState("");
  const [reason, setReason] = useState("");
  const [location, setLocation] = useState("");
  const [timestamp, setTimestamp] = useState(false);
  const [embed, setEmbed] = useState(true);
  const [inSignature, setInSignature] = useState(false);
  const [scale, setScale] = useState(0); // the handwritten signature's; Go remembers the one used
  useEffect(() => {
    settings.get().then((s) => {
      setScale(s.signatureScale);
      setTsaUrl(s.tsaUrl);
      setReason(s.defaultReason);
      setLocation(s.defaultLocation);
      setTimestamp(s.tsaUrl !== "");
      setEmbed(s.embedValidationData);
      setInSignature(s.validationDataInSignature);
    }, onError);
  }, []);
  return { tsaUrl, reason, setReason, location, setLocation, timestamp, setTimestamp, embed, setEmbed, inSignature, setInSignature, scale, setScale };
}

export function SignDialog({ doc, target, boxes, initialsBoxes, canCertify, xfa, emptyFields, missingRequired, onShowField, onClose, onSigned }: Props) {
  const open = target !== null;
  return (
    <Dialog open={open} onClose={onClose} title="Sign document" subtitle={doc.name} icon={<Pen className="mt-0.5 size-5 text-accent" />} className="max-w-2xl">
      {open && <SignBody doc={doc} target={target} boxes={boxes} initialsBoxes={initialsBoxes} canCertify={canCertify} xfa={xfa} emptyFields={emptyFields} missingRequired={missingRequired} onShowField={onShowField} onClose={onClose} onSigned={onSigned} />}
    </Dialog>
  );
}

function SignBody({ doc, target, boxes, initialsBoxes, canCertify, xfa, emptyFields, missingRequired = [], onShowField, onClose, onSigned }: Props & { target: SignTarget }) {
  const [contact, setContact] = useState("");
  const [certify, setCertify] = useState(0);
  const [lock, setLock] = useState(false);
  // Empty signature boxes nobody could sign once the document is locked
  // (the one being signed aside).
  const openBoxes = boxes.length + emptyFields.length - ("field" in target && emptyFields.some((f) => f.name === target.field) ? 1 : 0);
  const locking = lock || certify === 1; // as Go reads it: a certification with no changes allowed locks
  // With others to sign after you, what you filled in is locked for them.
  const [lockFilled, setLockFilled] = useState(openBoxes > 0);
  // The field signed, as it was prepared for you: initials boxes and a lock.
  const prepared = "field" in target ? emptyFields.find((f) => f.name === target.field) : undefined;
  const preparedInitials = new Set((prepared?.initials ?? []).map((w) => w.page)).size;
  const [secret, setSecret] = useState("");
  const [step, setStep] = useState<SigningStep | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [done, setDone] = useState<SignResult | null>(null);
  const [outPath, setOutPath] = useState("");
  const { drawn, save: saveDrawn, padOpen, setPadOpen } = useHandSignature((e) => setNotice(errorMessage(e)));
  const [useDrawn, setUseDrawn] = useState(true);
  const initials = useInitials((e) => setNotice(errorMessage(e)), initialsBoxes.length > 0);
  const picker = useIdentities((e) => setNotice(errorMessage(e)));
  const identity = picker.identity;
  const { tsaUrl, reason, setReason, location, setLocation, timestamp, setTimestamp, embed, setEmbed, inSignature, setInSignature, scale, setScale } = useSigningDefaults((e) => setNotice(errorMessage(e)));

  // Progress counts only while this dialog's own call runs: a late event,
  // or one from a batch, must not leave it looking busy.
  const busy = useRef(false);
  useEffect(() => onSigningProgress((p) => busy.current && setStep(p.step)), []);

  const working = step !== null;
  const canSign = identity !== null && !identity.problem && !working && (!identity.needsSecret || secret !== "");

  const run = async (withTimestamp: boolean) => {
    if (!identity || busy.current) return;
    setFailure(null);
    let out = outPath;
    if (!out) {
      try {
        out = await signing.chooseOutput(doc.id);
      } catch (e) {
        setFailure({ code: "failed", message: errorMessage(e), countLow: false });
        return;
      }
      if (!out) return; // cancelled
      setOutPath(out);
    }
    busy.current = true;
    setStep("signing");
    try {
      const res = await signing.sign(
        {
          docId: doc.id,
          identityId: identity.id,
          field: "field" in target ? target.field : "",
          page: target.page ?? 0,
          rect: "field" in target ? [0, 0, 0, 0] : target.rect,
          reason,
          location,
          contact,
          timestamp: withTimestamp,
          drawing: useDrawn && drawn !== null,
          drawingScale: scale,
          initials: !xfa && initials.on,
          initialsCorner: initials.corner,
          initialsBoxes,
          embedValidationData: embed,
          validationDataInSignature: inSignature,
          outPath: out,
          boxes,
          certify: xfa ? 0 : certify,
          lock: !xfa && lock,
          lockFilled: !xfa && !locking && lockFilled,
        },
        secret,
      );
      setSecret("");
      if (res.error) {
        if (res.error.code !== "cancelled") setFailure(res.error);
        return;
      }
      if (res.doc) onSigned(res.doc);
      setDone(res);
    } catch (e) {
      setFailure({ code: "failed", message: errorMessage(e), countLow: false });
    } finally {
      busy.current = false;
      setStep(null);
    }
  };

  if (done) return <Done result={done} onClose={onClose} />;

  return (
    <>
      <div className="space-y-5 px-5 py-5">

        <IdentityPicker
          picker={picker}
          disabled={working}
          onSelect={() => {
            setSecret("");
            setFailure(null);
          }}
        />

        {identity?.needsSecret && (
          <Field label="Password" hint="Asked for each signature, never stored.">
            <PasswordInput value={secret} onChange={setSecret} disabled={working} onEnter={() => canSign && run(timestamp)} autoFocus />
          </Field>
        )}
        {identity && !identity.needsSecret && identity.source === "token" && <p className="text-xs text-fg-muted">macOS asks for the token's PIN when you sign.</p>}

        <section className="grid grid-cols-[1fr_auto] gap-5">
          <div className="space-y-2.5">
            <Field label="Reason">
              <TextInput value={reason} onChange={setReason} disabled={working} placeholder="I approve this document" />
            </Field>
            <Field label="Location">
              <TextInput value={location} onChange={setLocation} disabled={working} placeholder="City" />
            </Field>
            <Field label="Contact">
              <TextInput value={contact} onChange={setContact} disabled={working} placeholder="Email or phone (optional)" />
            </Field>
          </div>
          <Preview name={identity?.name || identity?.label || "Your name"} drawn={useDrawn ? drawn : null} scale={scale} reason={reason} location={location} rect={target.rect} rotate={target.rotate} />
        </section>

        {boxes.length > 0 && (
          <p className="text-xs text-fg-muted">
            Also adds {boxes.length === 1 ? "an empty signature box" : `${boxes.length} empty signature boxes`} for other signers. Your signature covers{" "}
            {boxes.length === 1 ? "it" : "them"}, so signing {boxes.length === 1 ? "it" : "them"} later keeps your signature valid.
          </p>
        )}
        <section className="divide-y divide-line rounded-xl bg-surface-2">
          {xfa ? (
            <p className="px-4 py-3 text-xs text-fg-muted">
              This is an XFA form. You sign it with an approval signature in one of its own fields, with the form drawn as the page it covers. The next signer can still fill in their
              part and sign theirs.
            </p>
          ) : (
            <>
              <div className="px-4 py-3">
                <p className="font-medium">Signature type</p>
                <div role="radiogroup" aria-label="Signature type" className="mt-2 space-y-1.5">
                  {signatureTypes.map((t, i) => {
                    const disabled = working || (i > 0 && !canCertify);
                    return (
                      <label
                        key={t.label}
                        className={cx(
                          "flex gap-2.5 rounded-lg px-2.5 py-2 ring-1",
                          certify === i ? "bg-bg ring-accent" : "ring-line",
                          disabled ? "opacity-60" : "cursor-pointer hover:bg-bg",
                        )}
                      >
                        <input type="radio" name="signature-type" checked={certify === i} disabled={disabled} onChange={() => setCertify(i)} className="mt-0.5 accent-accent" />
                        <span>
                          <span className="block text-[13px] font-medium">{t.label}</span>
                          <span className="block text-xs text-fg-muted">{t.hint}</span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                {!canCertify && <p className="mt-2 text-xs text-fg-muted">The document is already signed: certifying is only possible as its first signature.</p>}
              </div>
              <Toggle
                label="Lock the document after signing"
                hint={
                  certify === 1
                    ? "A certification with no changes allowed already locks the document."
                    : "When you are the last signer: after you, nobody can fill in, comment on or sign the document."
                }
                checked={locking}
                disabled={working || certify === 1}
                onChange={setLock}
              />
              {locking && openBoxes > 0 && (
                <p className="px-4 py-2.5 text-xs text-warning">
                  {openBoxes === 1 ? "An empty signature box is" : `${openBoxes} empty signature boxes are`} left for other signers: once the document is locked, nobody can sign {openBoxes === 1 ? "it" : "them"}.
                </p>
              )}
              {!locking && (
                <Toggle
                  label="Lock the fields filled in so far"
                  hint="Form fields that hold a value when you sign can no longer change without breaking your signature. Others can still fill in the empty ones and sign."
                  checked={lockFilled}
                  disabled={working}
                  onChange={setLockFilled}
                />
              )}
              {prepared?.lock && !locking && (
                <p className="px-4 py-2.5 text-xs text-fg-muted">
                  {prepared.lock.action === "Include"
                    ? `This box was prepared to lock ${prepared.lock.fields?.join(", ")} when you sign it.`
                    : prepared.lock.action === "Exclude"
                      ? `This box was prepared to lock every field except ${prepared.lock.fields?.join(", ") || "none"} when you sign it.`
                      : "This box was prepared to lock every field when you sign it."}
                </p>
              )}
            </>
          )}
          {drawn ? (
            <>
              <Toggle label="Show my handwritten signature" hint="Drawn in place of your name, next to the details." checked={useDrawn} disabled={working} onChange={setUseDrawn} />
              {useDrawn && (
                <Row label="Signature size">
                  <input
                    type="range"
                    min={30}
                    max={100}
                    step={5}
                    value={Math.round(scale * 100)}
                    disabled={working}
                    aria-label="Signature size"
                    onChange={(e) => setScale(Number(e.target.value) / 100)}
                    className="w-40 accent-accent"
                  />
                  <span className="-ml-4 w-9 text-right text-xs text-fg-muted tabular-nums">{Math.round(scale * 100)}%</span>
                </Row>
              )}
            </>
          ) : (
            <Row label="Handwritten signature" hint="Draw it once to show it in your signatures. It is saved on this Mac.">
              <Button size="sm" disabled={working} onClick={() => setPadOpen(true)}>
                Draw
              </Button>
            </Row>
          )}
          {preparedInitials > 0 && (
            <p className="px-4 py-2.5 text-xs text-fg-muted">
              This box has boxes for your initials on {preparedInitials} {preparedInitials === 1 ? "page" : "pages"}: your initials fill them
              {initials.drawn ? " (your handwritten ones)" : ", typed from your certificate until you draw them"}.
            </p>
          )}
          {!xfa && (
            <InitialsOptions
              state={initials}
              working={working}
              hint={
                initialsBoxes.length > 0
                  ? `Where you drew them on ${initialsBoxes.length} ${initialsBoxes.length === 1 ? "page" : "pages"}, and in a corner of every other page but the signature's, as part of this signature.`
                  : "Puts your initials in a corner of every page but the signature's, as part of this signature: changing them later shows as a change to it."
              }
            />
          )}
          <Toggle
            label="Add a timestamp"
            hint={tsaUrl ? "From your timestamp server, so the signing time does not depend on this computer's clock." : "Set a timestamp server in Settings to add one."}
            checked={timestamp}
            disabled={!tsaUrl || working}
            onChange={setTimestamp}
          />
          <Toggle
            label="Add validation data (LTV)"
            hint="Embeds the certificates' revocation status, so the signature can be checked after they expire. Contacts the certificate authority."
            checked={embed}
            disabled={working}
            onChange={setEmbed}
          />
          {embed && <InSignatureToggle checked={inSignature} forced={xfa ? "an XFA form" : locking ? "a signature that allows no changes" : null} disabled={working} onChange={setInSignature} />}
        </section>

      </div>
      <SignaturePad open={padOpen} onClose={() => setPadOpen(false)} onSave={saveDrawn} />
      {/* Errors sit with the buttons, so they are seen whatever the scroll position. */}
      <footer className="sticky bottom-0 space-y-2.5 border-t border-line bg-surface px-5 py-3">
        {notice && <Banner tone="warn">{notice}</Banner>}
        {missingRequired.length > 0 && !working && (
          <Banner tone="warn">
            {missingRequired.length === 1 ? "A required field is empty: " : `${missingRequired.length} required fields are empty: `}
            {missingRequired
              .slice(0, 4)
              .map((f) => `“${f.label}” (page ${f.page})`)
              .join(", ")}
            {missingRequired.length > 4 && `, and ${missingRequired.length - 4} more`}. You can still sign, but the form is incomplete.
            {onShowField && (
              <div className="mt-2">
                <Button size="sm" onClick={() => onShowField(missingRequired[0].page)}>
                  Fill {missingRequired.length === 1 ? "it" : "them"} in first
                </Button>
              </div>
            )}
          </Banner>
        )}
        {failure && (
          <Banner tone="error">
            {failure.message}
            {failure.countLow && " Few tries are left: check the PIN before trying again."}
            {failure.code === "tsa" && (
              <div className="mt-2 flex items-center gap-2">
                <Button size="sm" disabled={!canSign} onClick={() => run(false)}>
                  Sign without a timestamp
                </Button>
                {/* The password or PIN is cleared after each try. */}
                {identity?.needsSecret && secret === "" && <span>Type the {identity.source === "p12" ? "password" : "PIN"} again first.</span>}
              </div>
            )}
          </Banner>
        )}
        <div className="flex items-center gap-2">
          {working && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              {stepText[step!]}
            </span>
          )}
          <div className="flex-1" />
          <Button size="sm" variant="ghost" disabled={working} onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" disabled={!canSign} onClick={() => run(timestamp)}>
            Sign and save
          </Button>
        </div>
      </footer>
    </>
  );
}

/** An approximation of the appearance Go draws (internal/sign/appearance.go: the same lines, two columns when w ≥ 2.5h). */
function Preview({ name, drawn, scale, reason, location, rect, rotate }: { name: string; drawn: HandSignature | null; scale: number; reason: string; location: string; rect?: number[]; rotate?: number }) {
  // The box as the reader sees it: a page turned a quarter swaps its sides.
  const sideways = rotate === 90 || rotate === 270;
  const w = rect ? Math.abs(sideways ? rect[3] - rect[1] : rect[2] - rect[0]) : 220;
  const h = rect ? Math.abs(sideways ? rect[2] - rect[0] : rect[3] - rect[1]) : 60;
  const width = 220;
  const height = Math.max(36, Math.min(140, (width * h) / Math.max(w, 1)));
  const wide = w >= 2.5 * h;
  const details = ["Digitally signed by " + name, "Date: " + appearanceDate(new Date()), reason && "Reason: " + reason, location && "Location: " + location].filter(Boolean);
  return (
    <div>
      <p className="mb-1 text-[11px] font-medium text-fg-muted">Preview</p>
      <div style={{ width, height }} className={cx("overflow-hidden rounded-sm bg-white p-1.5 text-black ring-1 ring-line", wide ? "flex items-center gap-2" : "flex flex-col")}>
        {drawn ? (
          <span className={cx("flex shrink-0 items-center justify-center", wide ? "h-full w-[45%]" : "h-[55%] w-full")}>
            <SignatureDrawing signature={drawn} className="shrink-0" scale={scale} />
          </span>
        ) : (
          <span className={cx("truncate leading-none", wide ? "w-[45%] text-[15px]" : "text-[17px]")}>{name}</span>
        )}
        <span className="min-w-0 flex-1 text-[6.5px] leading-tight">
          {details.map((d) => (
            <span key={d as string} className="block truncate">
              {d}
            </span>
          ))}
        </span>
      </div>
    </div>
  );
}

/** The date as Go writes it in the appearance: 2006.01.02 15:04:05 +03'00'. */
function appearanceDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  const off = -d.getTimezoneOffset();
  const sign = off < 0 ? "-" : "+";
  return `${d.getFullYear()}.${p(d.getMonth() + 1)}.${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${sign}${p(Math.floor(Math.abs(off) / 60))}'${p(Math.abs(off) % 60)}'`;
}

function Done({ result, onClose }: { result: SignResult; onClose: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const doc = result.doc;
  const send = (p: Promise<unknown>) => {
    setError(null);
    p.catch((e) => setError(errorMessage(e)));
  };
  return (
    <>
      <div className="space-y-3 px-5 py-5">
        <p className="flex items-center gap-2 font-medium text-valid">
          <CircleCheck className="size-5" />
          Signed. The signed copy is open in a new tab.
        </p>
        {!result.ltv && (
          <Banner tone="warn">
            The signature is valid, but not long-term validated (LTV): {(result.missing ?? []).join("; ")}. It can be checked online while the certificates remain valid.
          </Banner>
        )}
        {result.notRecorded && <NotRecorded what="This signature" />}
        {error && <Banner tone="error">{error}</Banner>}
      </div>
      <footer className="sticky bottom-0 flex items-center gap-2 border-t border-line bg-surface px-5 py-3">
        {doc && (
          <>
            <Button size="sm" onClick={(e) => send(documents.share(doc.id, e.currentTarget))}>
              <Share className="size-3.5" />
              Share…
            </Button>
            <Button size="sm" onClick={() => send(documents.email(doc.id))}>
              <Mail className="size-3.5" />
              Email
            </Button>
          </>
        )}
        <div className="flex-1" />
        <Button size="sm" variant="primary" onClick={onClose}>
          Done
        </Button>
      </footer>
    </>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="flex items-center gap-3">
      <span className="w-20 shrink-0 text-fg-muted">{label}</span>
      {children}
      {hint && <span className="text-xs text-fg-muted">{hint}</span>}
    </label>
  );
}

export function TextInput({ value, onChange, disabled, placeholder }: { value: string; onChange: (v: string) => void; disabled: boolean; placeholder: string }) {
  return (
    <input
      value={value}
      disabled={disabled}
      placeholder={placeholder}
      onChange={(e) => onChange(e.target.value)}
      className="h-8 min-w-0 flex-1 rounded-lg border border-line bg-bg px-2.5 outline-none placeholder:text-fg-muted/60 focus:border-accent"
    />
  );
}

export { PasswordInput };

/**
 * Where validation data goes: inside the signature (adbe-revocationInfoArchival) or in a
 * DSS update after it. forced names why it can only go inside (Go does so
 * whatever is sent).
 */
/** The "validation data in the signature" option, as Settings names it too. */
export const IN_SIGNATURE_LABEL = "Embed validation data in the signature";

export function InSignatureToggle({ checked, forced, disabled, onChange }: { checked: boolean; forced: string | null; disabled: boolean; onChange: (v: boolean) => void }) {
  return (
    <Toggle
      label={IN_SIGNATURE_LABEL}
      hint={
        forced
          ? `Always for ${forced}: nothing may be added after it.`
          : "Nothing is added to the document after the signature. Best when you are the last signer. Leave it off to add the data after the signature instead, where it can be renewed later (PAdES-LTA). The timestamp server's own status is not included."
      }
      checked={checked || forced !== null}
      disabled={disabled || forced !== null}
      onChange={onChange}
    />
  );
}

export function Toggle({ label, hint, checked, disabled, onChange }: { label: string; hint: string; checked: boolean; disabled: boolean; onChange: (v: boolean) => void }) {
  return (
    <Row label={label} hint={hint} disabled={disabled}>
      <Switch label={label} checked={checked} onChange={(v) => !disabled && onChange(v)} />
    </Row>
  );
}
