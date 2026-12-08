import { useEffect, useRef, useState } from "react";
import { documents, onSigningProgress, signing, type BatchItem, type AutoPlacement, type BatchResult, type DocumentMeta, type Progress } from "../api";
import { errorMessage, fileName } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, IconButton } from "./ui/Button";
import { Row, SegmentedControl } from "./ui/controls";
import { AlertTriangle, CircleCheck, FileText, Loader, Mail, Pen, Plus, Share, Trash } from "./ui/icons";
import { SectionLabel } from "./Rail";
import { useHandSignature } from "./HandSignature";
import { IdentityPicker, useIdentities } from "./IdentityPicker";
import { Banner } from "./ui/Banner";
import { NotRecorded } from "./HistoryNote";
import { Field, InSignatureToggle, PasswordInput, TextInput, Toggle, stepText, useSigningDefaults } from "./SignDialog";
import { InitialsOptions, cornerOptions, useInitials } from "./InitialsOptions";

interface Props {
  open: boolean;
  onClose: () => void;
  /** A signed copy the user chose to open. */
  onOpened: (meta: DocumentMeta) => void;
  /** The documents to sign, chosen already (Finder's Services menu). */
  paths?: string[];
}

/** Box sizes, in points as the page reads. */
const sizes = {
  small: { width: 160, height: 48 },
  medium: { width: 200, height: 60 },
  large: { width: 260, height: 78 },
};

/** Signs several documents with one identity; each signature is placed automatically. */
export function BatchSignDialog({ open, paths, onClose, onOpened }: Props) {
  return (
    <Dialog open={open} onClose={onClose} title="Sign several documents" subtitle="Each document gets a signed copy; the originals are not changed." icon={<Pen className="mt-0.5 size-5 text-accent" />} className="max-w-2xl">
      {open && <BatchBody paths={paths} onClose={onClose} onOpened={onOpened} />}
    </Dialog>
  );
}

function BatchBody({ paths: initial, onClose, onOpened }: Omit<Props, "open">) {
  const [paths, setPaths] = useState<string[]>(initial ?? []);
  const [notice, setNotice] = useState<string | null>(null);
  const report = (e: unknown) => setNotice(errorMessage(e));
  const picker = useIdentities(report);
  const identity = picker.identity;
  const [secret, setSecret] = useState("");
  const [emptyField, setEmptyField] = useState(true);
  const [lockFilled, setLockFilled] = useState(false);
  const [lastPage, setLastPage] = useState(true);
  const [corner, setCorner] = useState("bottom-right");
  const [size, setSize] = useState<keyof typeof sizes>("medium");
  const { tsaUrl, reason, setReason, location, setLocation, timestamp, setTimestamp, embed, setEmbed, inSignature, setInSignature, scale } = useSigningDefaults(report);
  const { drawn } = useHandSignature(report);
  const [useDrawn, setUseDrawn] = useState(true);
  const initials = useInitials(report);
  const [outDir, setOutDir] = useState("");
  const [progress, setProgress] = useState<Progress | null>(null);
  const [result, setResult] = useState<BatchResult | null>(null);

  // Progress counts only while this dialog's own batch runs.
  const busy = useRef(false);
  useEffect(() => onSigningProgress((p) => busy.current && setProgress(p)), []);

  // Files asked for while the dialog is open (Finder's "Sign with RDS
  // eSign" again) join its list; once a batch has run, they are the next.
  useEffect(() => {
    if (initial?.length) setPaths((cur) => [...cur, ...initial.filter((p) => !cur.includes(p))]);
  }, [initial]);

  const working = progress !== null;
  const canSign = paths.length > 0 && identity !== null && !identity.problem && !working && (!identity.needsSecret || secret !== "");

  const addDocuments = () => signing.chooseDocuments().then((ps) => setPaths((cur) => [...cur, ...ps.filter((p) => !cur.includes(p))]), report);

  const run = async () => {
    if (!identity || busy.current) return;
    setNotice(null);
    busy.current = true;
    setProgress({ step: "signing", index: 1, total: paths.length });
    try {
      const placement: AutoPlacement = { emptyField, lastPage, corner, ...sizes[size] };
      const res = await signing.signBatch(
        { paths, identityId: identity.id, placement, reason, location, contact: "", timestamp, drawing: useDrawn && drawn !== null, drawingScale: scale, initials: initials.on, initialsCorner: initials.corner, lockFilled, embedValidationData: embed, validationDataInSignature: inSignature, outDir },
        secret,
      );
      setSecret("");
      if (res.error) {
        if (res.error.code !== "cancelled") setNotice(res.error.message);
        return;
      }
      setResult(res);
    } catch (e) {
      report(e);
    } finally {
      busy.current = false;
      setProgress(null);
    }
  };

  if (result) {
    const more = paths.filter((p) => !result.items?.some((i) => i.path === p));
    const next = () => {
      setPaths(more);
      setResult(null);
    };
    return <Results result={result} more={more.length} onMore={next} onClose={onClose} onOpened={onOpened} onError={report} notice={notice} />;
  }

  return (
    <>
      <div className="space-y-5 px-5 py-5">
        <section>
          <div className="mb-2 flex h-7 items-center justify-between">
            <SectionLabel>Documents</SectionLabel>
            <Button size="sm" variant="ghost" disabled={working} onClick={addDocuments}>
              <Plus className="size-3.5" />
              Add documents
            </Button>
          </div>
          {paths.length === 0 ? (
            <button type="button" onClick={addDocuments} className="w-full rounded-xl border border-dashed border-line px-4 py-5 text-xs text-fg-muted hover:border-fg-muted/40">
              Choose the PDFs to sign
            </button>
          ) : (
            <div className="max-h-48 divide-y divide-line overflow-y-auto rounded-xl bg-surface-2">
              {paths.map((p) => (
                <div key={p} className="flex items-center gap-3 px-4 py-2">
                  <FileText className="size-4 shrink-0 text-fg-muted" />
                  <p className="min-w-0 flex-1 truncate" title={p}>
                    {fileName(p)}
                  </p>
                  <IconButton label="Remove from the list" disabled={working} onClick={() => setPaths((cur) => cur.filter((x) => x !== p))}>
                    <Trash className="size-4" />
                  </IconButton>
                </div>
              ))}
            </div>
          )}
        </section>

        <IdentityPicker picker={picker} disabled={working} onSelect={() => setSecret("")} />
        {identity?.needsSecret && (
          <Field label="Password" hint="Asked once for all the documents, never stored.">
            <PasswordInput value={secret} onChange={setSecret} disabled={working} onEnter={() => canSign && run()} />
          </Field>
        )}
        {identity?.source === "token" && <p className="text-xs text-fg-muted">macOS asks for the token's PIN when signing starts.</p>}

        <section className="divide-y divide-line rounded-xl bg-surface-2">
          <Toggle label="Use an empty signature field" hint="When a document has one, the signature goes there instead." checked={emptyField} disabled={working} onChange={setEmptyField} />
          <Row label="Otherwise, on the">
            <SegmentedControl
              value={lastPage ? "last" : "first"}
              onChange={(v) => !working && setLastPage(v === "last")}
              options={[
                { value: "first", label: "First page" },
                { value: "last", label: "Last page" },
              ]}
            />
          </Row>
          <Row label="In the corner">
            <SegmentedControl value={corner} onChange={(v) => !working && setCorner(v)} options={cornerOptions} />
          </Row>
          <Row label="Size">
            <SegmentedControl
              value={size}
              onChange={(v) => !working && setSize(v)}
              options={[
                { value: "small", label: "Small" },
                { value: "medium", label: "Medium" },
                { value: "large", label: "Large" },
              ]}
            />
          </Row>
        </section>

        <section className="space-y-2.5">
          <Field label="Reason">
            <TextInput value={reason} onChange={setReason} disabled={working} placeholder="I approve this document" />
          </Field>
          <Field label="Location">
            <TextInput value={location} onChange={setLocation} disabled={working} placeholder="City" />
          </Field>
        </section>

        <section className="divide-y divide-line rounded-xl bg-surface-2">
          {drawn && <Toggle label="Show my handwritten signature" hint={`At ${Math.round(scale * 100)}%, as last used.`} checked={useDrawn} disabled={working} onChange={setUseDrawn} />}
          <InitialsOptions state={initials} working={working} hint="Puts your initials in a corner of every page but the signature's, in each document." />
          <Toggle
            label="Lock the fields filled in so far"
            hint="In each document, form fields that hold a value when you sign can no longer change without breaking your signature."
            checked={lockFilled}
            disabled={working}
            onChange={setLockFilled}
          />
          <Toggle
            label="Add a timestamp"
            hint={tsaUrl ? "From your timestamp server." : "Set a timestamp server in Settings to add one."}
            checked={timestamp}
            disabled={!tsaUrl || working}
            onChange={setTimestamp}
          />
          <Toggle label="Add validation data (LTV)" hint="Contacts the certificate authority for each document." checked={embed} disabled={working} onChange={setEmbed} />
          {embed && <InSignatureToggle checked={inSignature} forced={null} disabled={working} onChange={setInSignature} />}
          <Row label="Save the signed copies" hint={outDir || "Next to each document, as “name.signed.pdf”."}>
            <div className="flex items-center gap-2">
              {outDir && (
                <Button size="sm" variant="ghost" disabled={working} onClick={() => setOutDir("")}>
                  Next to each
                </Button>
              )}
              <Button size="sm" disabled={working} onClick={() => signing.chooseFolder().then((d) => d && setOutDir(d), report)}>
                Choose folder
              </Button>
            </div>
          </Row>
        </section>
      </div>
      <footer className="sticky bottom-0 space-y-2.5 border-t border-line bg-surface px-5 py-3">
        {notice && <Banner tone="error">{notice}</Banner>}
        <div className="flex items-center gap-2">
          {progress && (
            <span className="flex items-center gap-2 text-xs text-fg-muted">
              <Loader className="size-4 animate-spin" />
              {progress.total > 0 && `${progress.index} of ${progress.total}: `}
              {stepText[progress.step]}
            </span>
          )}
          <div className="flex-1" />
          {working ? (
            <Button size="sm" variant="ghost" onClick={() => signing.cancelBatch()}>
              Stop after this one
            </Button>
          ) : (
            <Button size="sm" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
          )}
          <Button size="sm" variant="primary" disabled={!canSign} onClick={run}>
            Sign {paths.length > 0 ? `${paths.length} ${paths.length === 1 ? "document" : "documents"}` : "documents"}
          </Button>
        </div>
      </footer>
    </>
  );
}

function Results({
  result,
  more,
  onMore,
  notice,
  onClose,
  onOpened,
  onError,
}: {
  result: BatchResult;
  /** Documents added since the batch started, to sign next. */
  more: number;
  onMore: () => void;
  notice: string | null;
  onClose: () => void;
  onOpened: (m: DocumentMeta) => void;
  onError: (e: unknown) => void;
}) {
  const items = result.items ?? [];
  const signed = items.filter((i) => !i.error).length;
  const open = (i: BatchItem) => documents.open(i.out!).then((m) => m && onOpened(m), onError);
  return (
    <>
      <div className="space-y-4 px-5 py-5">
        <p className="font-medium">
          {signed} of {items.length} signed{result.cancelled ? " (stopped)" : ""}.
        </p>
        {result.notRecorded && <NotRecorded what="Some of these signatures" />}
        <div className="max-h-80 divide-y divide-line overflow-y-auto rounded-xl bg-surface-2">
          {items.map((i) => (
            <div key={i.path} className="flex items-center gap-3 px-4 py-2.5">
              {i.error ? <AlertTriangle className="size-4 shrink-0 text-invalid" /> : <CircleCheck className="size-4 shrink-0 text-valid" />}
              <div className="min-w-0 flex-1">
                <p className="truncate" title={i.path}>
                  {fileName(i.path)}
                </p>
                <p className="truncate text-xs text-fg-muted">{i.error ? i.error.message : `${fileName(i.out!)}${i.ltv ? "" : " · not LTV: " + (i.missing ?? []).join("; ")}`}</p>
              </div>
              {!i.error && (
                <>
                  <IconButton label="Share" onClick={(e) => documents.shareFile(i.out!, e.currentTarget).catch(onError)}>
                    <Share />
                  </IconButton>
                  <IconButton label="Email" onClick={() => documents.emailFile(i.out!).catch(onError)}>
                    <Mail />
                  </IconButton>
                  <Button size="sm" onClick={() => open(i)}>
                    Open
                  </Button>
                </>
              )}
            </div>
          ))}
        </div>
      </div>
      <footer className="sticky bottom-0 space-y-2.5 border-t border-line bg-surface px-5 py-3">
        {notice && <Banner tone="error">{notice}</Banner>}
        <div className="flex items-center">
          <div className="flex-1" />
          {more > 0 && (
            <Button size="sm" className="mr-2" onClick={onMore}>
              Sign {more} more {more === 1 ? "document" : "documents"}
            </Button>
          )}
          <Button size="sm" variant="primary" onClick={onClose}>
            Done
          </Button>
        </div>
      </footer>
    </>
  );
}
