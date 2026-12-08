import { updates, useUpdate, type UpdateStatus } from "../api";
import { formatBytes, formatDate, formatDateTime } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Row, Switch } from "./ui/controls";
import { Banner } from "./ui/Banner";
import { Download, RefreshCw } from "./ui/icons";
import { Section } from "./SettingsSection";

/** Whether the title bar shows that an update is available. */
export const updateNoticed = (s: UpdateStatus | null) => !!s?.available && !s.skipped;

/** What the dialog and Settings say while there is no answer to show. */
const waitingText = (s: UpdateStatus) => (!s.configured ? "Updates are not set up in this build." : s.checking ? "Checking…" : "");

/** A newer version: its notes, then download it, checked, and open the disk image. */
export function UpdateDialog({ open, onClose, onError }: { open: boolean; onClose: () => void; onError: (e: unknown) => void }) {
  const status = useUpdate();
  const rel = status?.available;
  const d = status?.download;
  const act = (p: Promise<unknown>) => p.catch(onError);
  const downloading = d?.state === "downloading";
  const done = d?.state === "done";

  let title = "Check for Updates";
  let subtitle = status ? waitingText(status) : "";
  if (status && !subtitle) {
    if (rel) {
      title = `Refulgo eSign ${rel.version} is available`;
      subtitle = `You have ${status.current}.${rel.releasedAt ? ` Released ${formatDate(rel.releasedAt)}.` : ""}${rel.appSize ? ` Takes ${formatBytes(rel.appSize)} once installed.` : ""}`;
    } else subtitle = status.error || `Refulgo eSign ${status.current} is the latest version.`;
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      subtitle={subtitle}
      className="max-w-lg"
      footer={
        <>
          {rel && !done && !downloading && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                act(updates.skip(rel.version));
                onClose();
              }}
            >
              Skip this version
            </Button>
          )}
          <span className="flex-1" />
          {rel && done && (
            <Button size="sm" variant="ghost" onClick={() => act(updates.revealDownload())}>
              Show in Finder
            </Button>
          )}
          {downloading && (
            <Button size="sm" variant="ghost" onClick={() => act(updates.cancelDownload())}>
              Cancel
            </Button>
          )}
          <Button size="sm" variant={rel ? "ghost" : "primary"} onClick={onClose}>
            {rel ? "Later" : "Done"}
          </Button>
          {rel && !done && (
            <Button size="sm" variant="primary" disabled={downloading} onClick={() => act(updates.download())}>
              <Download className="size-3.5" />
              {downloading ? "Downloading…" : `Download (${formatBytes(rel.size)})`}
            </Button>
          )}
          {rel && done && (
            <Button size="sm" variant="primary" onClick={() => act(updates.openDownload())}>
              Open installer
            </Button>
          )}
        </>
      }
    >
      {rel && (
        <div className="space-y-3 px-5 py-4 text-[13px]">
          {rel.notes && <p className="max-h-64 overflow-y-auto whitespace-pre-wrap text-fg">{rel.notes}</p>}
          {downloading && d && (
            <div className="h-1.5 overflow-hidden rounded-full bg-surface-2" role="progressbar" aria-valuenow={d.received} aria-valuemax={rel.size}>
              <div className="h-full bg-accent transition-[width]" style={{ width: `${rel.size ? (100 * d.received) / rel.size : 0}%` }} />
            </div>
          )}
          {d?.state === "failed" && <Banner tone="error">{d.error}</Banner>}
          {done && (
            <p className="text-xs text-fg-muted">
              Saved in Downloads{d?.verified ? ", its checksum and signature checked" : ", its checksum checked (this build cannot check the signature)"}. Open the
              installer, quit Refulgo eSign, and drag the new version into Applications to replace this one.
            </p>
          )}
        </div>
      )}
    </Dialog>
  );
}

/** Settings › Updates. */
export function UpdatesSection({ auto, onAuto, onError }: { auto: boolean; onAuto: (v: boolean) => void; onError: (e: unknown) => void }) {
  const status = useUpdate();
  if (!status) return null;
  const hint =
    waitingText(status) ||
    (status.error
        ? status.error
        : status.available
          ? `Version ${status.available.version} is available.`
          : status.lastCheck
            ? `Up to date · checked ${formatDateTime(status.lastCheck)}`
            : "Not checked yet.");
  return (
    <Section title="Updates">
      <Row label={`Refulgo eSign ${status.current}`} hint={hint}>
        <Button size="sm" disabled={!status.configured || status.checking} onClick={() => updates.check().catch(onError)}>
          <RefreshCw className={status.checking ? "size-3.5 animate-spin" : "size-3.5"} />
          Check now
        </Button>
      </Row>
      <Row label="Check for updates automatically" hint="Once a day. Only the app's version is sent." disabled={!status.configured}>
        <Switch label="Check for updates automatically" checked={auto} onChange={onAuto} />
      </Row>
    </Section>
  );
}
