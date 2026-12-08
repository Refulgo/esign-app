import { useEffect, useState } from "react";
import { profiles } from "../profiles";
import type { ThemePref } from "../theme/useTheme";
import { settings, signing, trust, useTrust, type About, type DefaultViewer, type Settings } from "../api";
import { errorMessage, fileName, formatDate, formatDateTime } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button, IconButton, cx } from "./ui/Button";
import { Row, SegmentedControl, Switch } from "./ui/controls";
import { Award, Code, FileText, Monitor, Moon, Plus, RefreshCw, Sun, Trash } from "./ui/icons";
import { Section } from "./SettingsSection";
import { SigningHistorySection } from "./SigningHistory";
import { UpdatesSection } from "./UpdateDialog";
import { LicensesDialog } from "./LicensesDialog";
import { Browser } from "@wailsio/runtime";
import { SignatureDrawing, SignaturePad, useHandSignature, type DrawingKind } from "./HandSignature";
import { Banner } from "./ui/Banner";
import { IN_SIGNATURE_LABEL } from "./SignDialog";

interface Props {
  open: boolean;
  onClose: () => void;
  themePref: ThemePref;
  onThemeChange: (p: ThemePref) => void;
}

export function SettingsDialog({ open, onClose, themePref, onThemeChange }: Props) {
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Settings"
      className="max-w-2xl"
      footer={
        <>
          <span className="flex-1" />
          <Button size="sm" variant="primary" onClick={onClose}>
            Done
          </Button>
        </>
      }
    >
      {/* Mounted only while open, so settings and trust are read fresh each time. */}
      {open && <SettingsBody themePref={themePref} onThemeChange={onThemeChange} />}
    </Dialog>
  );
}

function SettingsBody({ themePref, onThemeChange }: Pick<Props, "themePref" | "onThemeChange">) {
  const [prefs, setPrefs] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [importAsk, setImportAsk] = useState(false);
  const status = useTrust();
  const manual = status?.manual ?? [];

  /** Reads the settings again, after Go changed them. */
  const reload = () => settings.get().then(setPrefs, (e) => setError(errorMessage(e)));
  useEffect(() => {
    reload();
  }, []);

  const update = (patch: Partial<Settings>) => {
    if (!prefs) return;
    const next = { ...prefs, ...patch };
    setPrefs(next);
    settings.update(next).catch((e) => setError(errorMessage(e)));
  };
  const onError = (e: unknown) => setError(errorMessage(e));
  const act = (p: Promise<unknown>) => p.catch(onError);

  return (
    <div className="space-y-6 px-5 py-5">
      {error && <p className="rounded-lg bg-invalid/10 px-3 py-2 text-xs text-invalid">{error}</p>}

      <Section title="Appearance">
        <Row label="Theme" hint="Follow the system appearance or choose one.">
          <SegmentedControl
            value={themePref}
            onChange={onThemeChange}
            options={[
              { value: "system", label: <><Monitor className="size-3.5" />System</> },
              { value: "light", label: <><Sun className="size-3.5" />Light</> },
              { value: "dark", label: <><Moon className="size-3.5" />Dark</> },
            ]}
          />
        </Row>
      </Section>

      {prefs && (
        <Section title="Verification">
          <Row label="Check signatures when a document opens" hint="Otherwise, check them from the Signatures panel.">
            <Switch label="Check signatures when a document opens" checked={prefs.verifyOnOpen} onChange={(v) => update({ verifyOnOpen: v })} />
          </Row>
          <Row label="Validation profile" hint={(profiles.find((p) => p.value === prefs.validationProfile) ?? profiles[1]).hint}>
            <SegmentedControl size="sm" value={prefs.validationProfile} onChange={(v) => update({ validationProfile: v })} options={profiles} />
          </Row>
          {!prefs.validationProfile && (
            <Row label="Require a timestamp" hint="Signatures without a trusted timestamp need review instead of being valid.">
              <Switch label="Require a timestamp" checked={prefs.requireTimestamp} onChange={(v) => update({ requireTimestamp: v })} />
            </Row>
          )}
          <Row
            label="Check revocation status online"
            hint="When a signature carries no revocation data, ask the certificate authority. This tells it which certificate you are checking."
          >
            <Switch label="Check revocation status online" checked={prefs.checkRevocationOnline} onChange={(v) => update({ checkRevocationOnline: v })} />
          </Row>
          <Row label="Verify signatures using" hint="For signatures without a trusted timestamp. The signing time is the usual choice.">
            <SegmentedControl
              size="sm"
              value={prefs.validationTime === "now" ? "now" : "signing"}
              onChange={(v) => update({ validationTime: v === "now" ? "now" : "" })}
              options={[
                { value: "signing", label: "Signing time" },
                { value: "now", label: "Current time" },
              ]}
            />
          </Row>
        </Section>
      )}

      {prefs && <SigningSection prefs={prefs} update={update} reload={reload} act={act} onError={onError} />}

      {prefs && <SigningHistorySection keep={prefs.keepSigningHistory} onKeep={(v) => update({ keepSigningHistory: v })} onError={onError} />}

      {prefs && (
        <Section title="Comments">
          <Row label="Your name" hint="Shown as the author of the comments, highlights and drawings you add. Leave empty to add them without a name.">
            <TextSetting value={prefs.annotationAuthor} placeholder="Name" onCommit={(v) => update({ annotationAuthor: v })} />
          </Row>
        </Section>
      )}

      <Section
        title="Trusted certificates"
        action={
          <Button size="sm" variant="ghost" onClick={() => setImportAsk(true)}>
            <Plus className="size-3.5" />
            Import certificate
          </Button>
        }
      >
        <Row
          label="EU trusted lists"
          hint={
            status?.refreshing
              ? "Downloading and verifying the lists…"
              : status?.lastError
                ? `Last update failed: ${status.lastError}`
                : status?.euCheckedAt
                  ? `${status.euCount.toLocaleString()} qualified services · checked ${formatDateTime(status.euCheckedAt)}${status.failedLists?.length ? ` · not updated: ${status.failedLists.join(", ")}` : ""}`
                  : "Not downloaded yet."
          }
        >
          <Button size="sm" disabled={!status || status.refreshing} onClick={() => act(trust.refreshEU())}>
            <RefreshCw className={status?.refreshing ? "size-3.5 animate-spin" : "size-3.5"} />
            {status?.refreshing ? "Updating" : "Update now"}
          </Button>
        </Row>
        {manual.length === 0 ? (
          <div className="px-4 py-3 text-xs text-fg-muted">
            No certificates trusted manually. Trust one from a signature's details, or import a certificate file.
          </div>
        ) : (
          manual.map((c) => (
            <div key={c.sha256} className="flex items-center gap-3 px-4 py-2.5">
              <span className="text-fg-muted">
                <Award className="size-4" />
              </span>
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium">{c.commonName}</p>
                <p className="truncate text-xs text-fg-muted">
                  Issued by {c.issuer || "itself"} · valid until {formatDate(c.validTo)}
                </p>
              </div>
              <IconButton label={`Stop trusting ${c.commonName}`} onClick={() => act(trust.removeManual(c.sha256))}>
                <Trash className="size-4" />
              </IconButton>
            </div>
          ))
        )}
      </Section>

      <DefaultAppSection onError={onError} />

      {prefs && <UpdatesSection auto={prefs.checkForUpdates} onAuto={(v) => update({ checkForUpdates: v })} onError={onError} />}

      <AboutSection />

      <Dialog
        open={importAsk}
        onClose={() => setImportAsk(false)}
        className="max-w-md"
        title="Import a certificate to trust?"
        footer={
          <>
            <span className="flex-1" />
            <Button size="sm" onClick={() => setImportAsk(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                setImportAsk(false);
                act(trust.importCertificate());
              }}
            >
              Choose certificate…
            </Button>
          </>
        }
      >
        <div className="space-y-3 px-5 py-4 text-[13px]">
          <Banner tone="warn">
            Trusting a certificate here does not check who the signer really is. It only makes this app accept the signatures that chain to it:
            confirm who operates it some other way first.
          </Banner>
          <p className="text-fg-muted">You can remove it later in this list.</p>
        </div>
      </Dialog>

      <EraseSection onError={onError} />
    </div>
  );
}

/** Settings › About: the app is open source (with a link to its code), and the licenses of what it includes. */
function AboutSection() {
  const [about, setAbout] = useState<About | null>(null);
  const [licenses, setLicenses] = useState(false);
  useEffect(() => {
    settings.about().then(setAbout, () => {});
  }, []);
  return (
    <Section title="About">
      <Row
        label="Refulgo eSign is open source"
        hint="Its source code is licensed under the Apache License 2.0. The license does not cover the Refulgo eSign name, logo or icon."
      >
        {about?.sourceUrl && (
          <Button size="sm" onClick={() => Browser.OpenURL(about.sourceUrl).catch(() => {})}>
            <Code className="size-3.5" />
            Source code
          </Button>
        )}
      </Row>
      <Row label="Open-source licenses" hint="The software Refulgo eSign includes, and its licenses.">
        <Button size="sm" onClick={() => setLicenses(true)}>
          <FileText className="size-3.5" />
          View
        </Button>
      </Row>
      <LicensesDialog open={licenses} onClose={() => setLicenses(false)} />
    </Section>
  );
}

/** Which app opens PDF documents: make it Refulgo eSign, or give them back to Preview. */
function DefaultAppSection({ onError }: { onError: (e: unknown) => void }) {
  const [viewer, setViewer] = useState<DefaultViewer | null>(null);
  const [busy, setBusy] = useState(false);
  const read = () => settings.defaultViewer().then(setViewer, () => {});
  useEffect(() => {
    read();
  }, []);
  const change = (p: Promise<void>) => {
    setBusy(true);
    p.catch(onError).finally(() => {
      setBusy(false);
      read();
    });
  };
  const current = viewer?.isDefault ? "Refulgo eSign opens PDF documents." : viewer?.app ? `${viewer.app} opens PDF documents.` : "";
  return (
    <Section title="Default app">
      <Row label="Open PDF documents with Refulgo eSign" hint={`${current} macOS asks you to confirm a change.`.trim()}>
        <Button size="sm" variant="primary" disabled={busy || !viewer || viewer.isDefault} onClick={() => change(settings.makeDefaultViewer())}>
          Make default
        </Button>
      </Row>
      {viewer && !viewer.isPreview && (
        <Row label="Give PDF documents back to Preview" hint="The app macOS opens them with when nothing else is chosen.">
          <Button size="sm" disabled={busy} onClick={() => change(settings.restorePreview())}>
            Restore Preview
          </Button>
        </Row>
      )}
    </Section>
  );
}

/** Erases everything the app keeps, then quits, after a confirmation. */
function EraseSection({ onError }: { onError: (e: unknown) => void }) {
  const [confirming, setConfirming] = useState(false);
  const [erasing, setErasing] = useState(false);
  const erase = () => {
    setErasing(true);
    settings.eraseAllDataAndQuit().catch((e) => {
      setErasing(false);
      onError(e);
    });
  };
  return (
    <Section title="Data">
      <Row
        label="Erase all data and quit"
        hint="Removes settings, recent files, the signing history, your handwritten signature and initials, trusted certificates, the EU list cache, logs, the timestamp server password and caches. Use it before removing the app. Your PDFs, signed copies and identities are not touched."
      >
        {!confirming && (
          <Button size="sm" variant="danger" onClick={() => setConfirming(true)}>
            <Trash className="size-3.5" />
            Erase
          </Button>
        )}
      </Row>
      {confirming && (
        <div className="space-y-2.5 px-4 py-3">
          <Banner tone="error">This cannot be undone. The app quits and starts fresh the next time it opens.</Banner>
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" disabled={erasing} onClick={() => setConfirming(false)}>
              Cancel
            </Button>
            <Button size="sm" variant="danger" disabled={erasing} onClick={erase}>
              {erasing ? "Erasing…" : "Erase and quit"}
            </Button>
          </div>
        </div>
      )}
    </Section>
  );
}

function SigningSection({
  prefs,
  update,
  reload,
  act,
  onError,
}: {
  prefs: Settings;
  update: (p: Partial<Settings>) => void;
  reload: () => Promise<void>;
  act: (p: Promise<unknown>) => void;
  onError: (e: unknown) => void;
}) {
  const [hasPassword, setHasPassword] = useState(false);
  const [password, setPassword] = useState("");
  useEffect(() => {
    signing.hasTSAPassword().then(setHasPassword, () => {});
  }, [prefs.tsaUsername]);

  const savePassword = () =>
    act(
      signing.setTSAPassword(prefs.tsaUsername, password).then(() => {
        setHasPassword(password !== "");
        setPassword("");
      }),
    );
  const files = prefs.p12Files ?? [];

  return (
    <Section
      title="Signing"
      action={
        <Button size="sm" variant="ghost" onClick={() => act(signing.importP12().then((added) => added && reload()))}>
          <Plus className="size-3.5" />
          Add identity file
        </Button>
      }
    >
      <DrawingRow kind="signature" label="Handwritten signature" hint="Drawn once, shown in your visible signatures next to the details." onError={onError} />
      <DrawingRow
        kind="initials"
        label="Handwritten initials"
        hint="Put on the other pages when you choose to initial them. Without them, your initials are typed from your certificate."
        onError={onError}
      />
      <Row label="Default reason">
        <TextSetting value={prefs.defaultReason} placeholder="I approve this document" onCommit={(v) => update({ defaultReason: v })} />
      </Row>
      <Row label="Default location">
        <TextSetting value={prefs.defaultLocation} placeholder="City" onCommit={(v) => update({ defaultLocation: v })} />
      </Row>
      <Row label="Add validation data (LTV)" hint="Embed the certificates' revocation status in new signatures. Contacts the certificate authority when signing.">
        <Switch label="Add validation data" checked={prefs.embedValidationData} onChange={(v) => update({ embedValidationData: v })} />
      </Row>
      {prefs.embedValidationData && (
        <Row
          label={IN_SIGNATURE_LABEL}
          hint="Instead of adding it to the document after the signature. Off by default: data added after the signature can be renewed later (PAdES-LTA). Always embedded for XFA forms and locked documents. You can change it for each signature."
        >
          <Switch label={IN_SIGNATURE_LABEL} checked={prefs.validationDataInSignature} onChange={(v) => update({ validationDataInSignature: v })} />
        </Row>
      )}
      <Row label="Timestamp server" hint="An RFC 3161 server (URL). Without one, signatures carry this computer's clock.">
        <TextSetting value={prefs.tsaUrl} placeholder="https://" onCommit={(v) => update({ tsaUrl: v.trim() })} />
      </Row>
      {prefs.tsaUrl && (
        <Row label="Server login" hint={hasPassword ? "A password is saved in your keychain." : "Only if the server asks for one. The password is kept in your keychain."}>
          <div className="flex items-center gap-2">
            <TextSetting value={prefs.tsaUsername} placeholder="User name" onCommit={(v) => update({ tsaUsername: v.trim() })} narrow />
            <input
              type="password"
              value={password}
              placeholder={hasPassword ? "••••••" : "Password"}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && savePassword()}
              className="h-7 w-28 rounded-md border border-line bg-bg px-2 text-xs outline-none focus:border-accent"
            />
            <Button size="sm" onClick={savePassword} disabled={password === "" && !hasPassword}>
              {password === "" && hasPassword ? "Remove" : "Save"}
            </Button>
          </div>
        </Row>
      )}
      {files.map((path) => (
        <div key={path} className="flex items-center gap-3 px-4 py-2.5">
          <span className="text-fg-muted">
            <FileText className="size-4" />
          </span>
          <p className="min-w-0 flex-1 truncate" title={path}>
            {fileName(path)}
          </p>
          <IconButton label="Remove from the identities" onClick={() => act(signing.forget(signing.p12Id(path)).then(reload))}>
            <Trash className="size-4" />
          </IconButton>
        </div>
      ))}
    </Section>
  );
}

/** A text field saved when it loses focus or on Enter. */
/** A saved handwritten drawing (signature or initials): its preview, Draw/Redraw and remove. */
function DrawingRow({ kind, label, hint, onError }: { kind: DrawingKind; label: string; hint: string; onError: (e: unknown) => void }) {
  const { drawn, save, padOpen, setPadOpen } = useHandSignature(onError, kind);
  return (
    <Row label={label} hint={hint}>
      <div className="flex items-center gap-2">
        {drawn && (
          <span className={cx("flex h-9 items-center justify-center rounded-md bg-white px-1.5 ring-1 ring-line", kind === "initials" ? "w-16" : "w-24")}>
            <SignatureDrawing signature={drawn} className="h-7 w-full" />
          </span>
        )}
        <Button size="sm" onClick={() => setPadOpen(true)}>
          {drawn ? "Redraw" : "Draw"}
        </Button>
        {drawn && (
          <IconButton label={`Remove the ${label.toLowerCase()}`} onClick={() => save(null)}>
            <Trash className="size-4" />
          </IconButton>
        )}
      </div>
      <SignaturePad kind={kind} open={padOpen} onClose={() => setPadOpen(false)} onSave={save} />
    </Row>
  );
}

function TextSetting({ value, placeholder, onCommit, narrow }: { value: string; placeholder: string; onCommit: (v: string) => void; narrow?: boolean }) {
  const [draft, setDraft] = useState(value);
  useEffect(() => setDraft(value), [value]);
  const commit = () => draft !== value && onCommit(draft);
  return (
    <input
      value={draft}
      placeholder={placeholder}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => e.key === "Enter" && commit()}
      className={`h-7 rounded-md border border-line bg-bg px-2 text-xs outline-none placeholder:text-fg-muted/60 focus:border-accent ${narrow ? "w-28" : "w-64"}`}
    />
  );
}


