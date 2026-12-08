import { useCallback, useEffect, useRef, useState } from "react";
import { documents, type DiskChange, type DocumentMeta } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { AlertTriangle } from "./ui/icons";

/** Sent (on window) after a document was reloaded from disk: its views drop what they kept unsaved. */
export const RELOADED_EVENT = "rdsesign:reloaded";

interface Props {
  tabs: DocumentMeta[];
  onError: (message: string) => void;
  onClose: (id: string) => void;
}

/**
 * Asks what to do when another app changed, moved or deleted an open
 * document's file: checked whenever the window comes back to the front.
 * "Decide later" (or Escape) asks again only once the file changes again.
 */
export function DiskChangeDialog({ tabs, onError, onClose }: Props) {
  const [queue, setQueue] = useState<DiskChange[]>([]);
  const [busy, setBusy] = useState(false);
  // The changes already asked about: doc → stamp.
  const asked = useRef(new Map<string, string>());
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  // Coming back to the window fires both focus and visibilitychange: one check.
  const checking = useRef(false);

  const check = useCallback(() => {
    const ids = tabsRef.current.map((t) => t.id);
    if (ids.length === 0 || checking.current) return;
    checking.current = true;
    documents
      .checkDisk(ids)
      .then(
        (changes) => {
          const fresh = changes.filter((c) => asked.current.get(c.docId) !== c.stamp);
          for (const c of fresh) asked.current.set(c.docId, c.stamp);
          if (fresh.length) setQueue((q) => [...q.filter((x) => !fresh.some((c) => c.docId === x.docId)), ...fresh]);
        },
        () => {},
      )
      .finally(() => (checking.current = false));
  }, []);

  useEffect(() => {
    const onVisible = () => document.visibilityState === "visible" && check();
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("focus", check);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [check]);

  // Closed tabs are not asked about.
  const current = queue.find((c) => tabs.some((t) => t.id === c.docId));
  const doc = current && tabs.find((t) => t.id === current.docId);
  const next = () => setQueue((q) => q.filter((c) => c !== current));

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await fn();
      next();
    } catch (e) {
      onError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const reload = () =>
    act(async () => {
      await documents.reloadFromDisk(current!.docId);
      window.dispatchEvent(new CustomEvent(RELOADED_EVENT, { detail: current!.docId }));
    });
  const keep = () => act(() => documents.keepOpened(current!.docId));

  const missing = current?.change === "missing";
  const unsaved = current?.unsaved ?? 0;
  return (
    <Dialog
      open={!!current}
      onClose={next}
      className="max-w-lg"
      icon={<AlertTriangle className="mt-0.5 size-5 text-warning" />}
      title={missing ? "The file was moved or deleted" : "The file was changed by another app"}
      subtitle={doc?.name}
      footer={
        <>
          <Button size="sm" variant="ghost" disabled={busy} onClick={next}>
            Decide later
          </Button>
          <div className="flex-1" />
          {missing ? (
            <Button size="sm" disabled={busy} onClick={() => (next(), onClose(current!.docId))}>
              Close the tab
            </Button>
          ) : (
            <Button size="sm" variant={current?.canKeep ? "secondary" : "primary"} disabled={busy} onClick={reload}>
              Reload
            </Button>
          )}
          {current?.canKeep && (
            <Button size="sm" variant="primary" disabled={busy} onClick={keep}>
              {missing ? "Save it back" : "Keep this version"}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-2 px-5 py-4 text-[13px] text-fg-muted">
        {missing ? (
          <p>Its file is no longer where it was opened from. The version open here can be saved back to {doc?.path}.</p>
        ) : (
          <p>
            The file on disk is no longer the version open here.{" "}
            {current?.canKeep
              ? "Reload it to see the other app's changes, or keep this version and write it over the file, replacing those changes."
              : "It was changed in place, so only the changed file can be shown: reload it."}
          </p>
        )}
        {unsaved > 0 && !missing && (
          <p className="text-warning">
            You have {unsaved} unsaved change{unsaved === 1 ? "" : "s"} here: reloading drops {unsaved === 1 ? "it" : "them"}; keeping writes {unsaved === 1 ? "it" : "them"} into the file.
          </p>
        )}
      </div>
    </Dialog>
  );
}
