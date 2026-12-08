import { useCallback, useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { annotations, documents, updates, forgetDocState, onMenuCommand, onOpenRequest, onQuitBlocked, passwords, validation, type DocumentMeta, type OpenRequest } from "./api";
import { closePdf } from "./pdf/pdf";
import { useTheme } from "./theme/useTheme";
import { TabBar } from "./components/TabBar";
import { SettingsDialog } from "./components/SettingsDialog";
import { BatchSignDialog } from "./components/BatchSignDialog";
import { MergeDialog } from "./components/MergeDialog";
import { DiskChangeDialog } from "./components/DiskChangeDialog";
import { UpdateDialog } from "./components/UpdateDialog";
import { LicensesDialog } from "./components/LicensesDialog";
import { HomeScreen } from "./screens/HomeScreen";
import { Workspace, type TabIntent } from "./screens/Workspace";
import { Button, IconButton, cx } from "./components/ui/Button";
import { Dialog } from "./components/ui/Dialog";
import { errorMessage, fileName } from "./format";
import { X } from "./components/ui/icons";

export default function App() {
  const theme = useTheme();
  const [tabs, setTabs] = useState<DocumentMeta[]>([]);
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  const [active, setActive] = useState<string>("home");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [updateOpen, setUpdateOpen] = useState(false);
  const [licensesOpen, setLicensesOpen] = useState(false);
  // Signing several documents: the documents chosen already, or null.
  const [batch, setBatch] = useState<string[] | null>(null);
  // What a tab was opened for (Finder's Services menu, --sign/--verify):
  // a new object for each request, so asking again acts again.
  const [intents, setIntents] = useState<Record<string, TabIntent>>({});
  // Merging starts with the document shown, when there is one.
  const [merge, setMerge] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const showError = useCallback((e: unknown) => setError(errorMessage(e)), []);

  const openMeta = useCallback((meta: DocumentMeta) => {
    setTabs((t) => (t.some((x) => x.id === meta.id) ? t : [...t, meta]));
    setActive(meta.id);
  }, []);

  // Save As: the tab's document now stands for another file.
  const moveMeta = useCallback((meta: DocumentMeta) => setTabs((t) => t.map((x) => (x.id === meta.id ? meta : x))), []);

  const openPath = useCallback(
    (path: string, intent?: "sign" | "verify") =>
      documents.open(path).then(
        (m) => {
          if (!m) return;
          openMeta(m);
          if (intent) setIntents((cur) => ({ ...cur, [m.id]: { kind: intent } }));
        },
        (e) => showError(`Could not open ${fileName(path)}: ${errorMessage(e)}`),
      ),
    [openMeta, showError],
  );
  const request = useCallback(
    (r: OpenRequest) => {
      const paths = r.paths ?? [];
      // Several documents to sign are signed together.
      if (r.intent === "sign" && paths.length > 1) setBatch(paths);
      else paths.forEach((p) => openPath(p, r.intent === "sign" || r.intent === "verify" ? r.intent : undefined));
    },
    [openPath],
  );

  const openDialog = useCallback(() => documents.openDialog().then((m) => m && openMeta(m), showError), [openMeta, showError]);

  // Closing a tab, or quitting, with unsaved annotation changes asks first.
  const [discard, setDiscard] = useState<{ kind: "close"; id: string; changes: number } | { kind: "quit"; changes: number } | null>(null);
  useEffect(() => onQuitBlocked((changes) => setDiscard({ kind: "quit", changes })), []);

  // The tab goes first: its views stop asking Go about the document before
  // Go forgets it (they would otherwise fail with "not open").
  const closeNow = useCallback((id: string) => {
    flushSync(() => {
      setActive((cur) => {
        if (cur !== id) return cur;
        const t = tabsRef.current;
        const i = t.findIndex((x) => x.id === id);
        const next = t.filter((x) => x.id !== id);
        return (next[i] ?? next[i - 1])?.id ?? "home";
      });
      setTabs((t) => t.filter((x) => x.id !== id));
    });
    documents.close(id);
    closePdf(id);
    forgetDocState(id);
    setIntents(({ [id]: _, ...rest }) => rest);
    validation.forget(id);
    passwords.forget(id);
  }, []);
  const close = useCallback(
    (id: string) =>
      annotations.unsaved(id).then(
        (changes) => (changes > 0 ? setDiscard({ kind: "close", id, changes }) : closeNow(id)),
        () => closeNow(id),
      ),
    [closeNow],
  );

  // Menu commands act on the active tab; keep it in a ref for the listener.
  const activeRef = useRef(active);
  activeRef.current = active;

  useEffect(() => {
    const offOpen = onOpenRequest(request);
    const offMenu = onMenuCommand((cmd) => {
      const id = activeRef.current;
      const doc = id !== "home";
      if (cmd === "open") openDialog();
      else if (cmd === "sign-several") setBatch([]);
      else if (cmd === "merge") setMerge(doc ? tabsRef.current.filter((t) => t.id === id).map((t) => t.path) : []);
      else if (cmd === "close-tab" && doc) close(id);
      else if (cmd === "print" && doc) documents.print(id).catch(showError);
      else if (cmd === "check-updates") {
        setUpdateOpen(true);
        updates.check().catch(showError);
      } else if (cmd === "licenses") setLicensesOpen(true);
    });
    // Files opened from Finder before the UI was listening.
    documents.takePendingOpens().then((reqs) => reqs.forEach(request));
    return () => {
      offOpen();
      offMenu();
    };
  }, [request, openDialog, close, showError]);

  useEffect(() => {
    if (!error) return;
    const t = setTimeout(() => setError(null), 6000);
    return () => clearTimeout(t);
  }, [error]);

  return (
    // data-file-drop-target: Wails delivers dropped files only over marked elements.
    <div data-file-drop-target className="flex h-full flex-col">
      <TabBar
        docs={tabs}
        active={active}
        onSelect={setActive}
        onClose={close}
        onHome={() => setActive("home")}
        themePref={theme.pref}
        onCycleTheme={theme.cycle}
        onSettings={() => setSettingsOpen(true)}
        onUpdate={() => setUpdateOpen(true)}
      />

      <main className="min-h-0 flex-1">
        {active === "home" && <HomeScreen onOpenDialog={openDialog} onOpenPath={openPath} onSignSeveral={() => setBatch([])} onMerge={() => setMerge([])} onError={showError} />}
        {/* Keep every open tab mounted so its view state survives tab switches. */}
        {tabs.map((t) => (
          <div key={t.id} className={cx("h-full", active !== t.id && "hidden")}>
            <Workspace meta={t} active={active === t.id} intent={intents[t.id]} onError={showError} onOpened={openMeta} onMoved={moveMeta} />
          </div>
        ))}
      </main>

      {error && (
        <div role="alert" className="fixed bottom-5 left-1/2 z-50 flex max-w-lg -translate-x-1/2 items-start gap-3 rounded-xl border border-line bg-bg px-4 py-3 shadow-xl">
          <p className="min-w-0 flex-1 text-[13px]">{error}</p>
          <IconButton label="Dismiss" onClick={() => setError(null)} className="-my-1 -mr-1.5">
            <X className="size-4" />
          </IconButton>
        </div>
      )}

      <Dialog
        open={discard !== null}
        onClose={() => setDiscard(null)}
        title={discard?.kind === "quit" ? "Quit without saving the changes?" : "Close without saving the changes?"}
        subtitle={
          discard?.kind === "close"
            ? `${tabs.find((t) => t.id === discard.id)?.name ?? "The document"} has ${discard.changes} unsaved change${discard.changes === 1 ? "" : "s"}.`
            : `${discard?.changes ?? 0} change${discard?.changes === 1 ? " is" : "s are"} not saved.`
        }
        className="max-w-md"
        footer={
          <>
            <div className="flex-1" />
            <Button size="sm" variant="ghost" onClick={() => setDiscard(null)}>
              Keep editing
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                const d = discard;
                setDiscard(null);
                if (d?.kind === "close") closeNow(d.id);
                else if (d) annotations.quitDiscarding();
              }}
            >
              {discard?.kind === "quit" ? "Quit" : "Close"}
            </Button>
          </>
        }
      >
        <p className="px-5 py-4 text-[13px] text-fg-muted">
          Changes are kept only when saved: ⌘S writes them into the document (a signed document's annotations are saved as a new copy instead).
        </p>
      </Dialog>
      <DiskChangeDialog tabs={tabs} onError={showError} onClose={closeNow} />
      <MergeDialog open={merge !== null} initial={merge ?? []} onClose={() => setMerge(null)} onOpened={openMeta} />
      <BatchSignDialog open={batch !== null} paths={batch ?? []} onClose={() => setBatch(null)} onOpened={openMeta} />
      <UpdateDialog open={updateOpen} onClose={() => setUpdateOpen(false)} onError={showError} />
      <LicensesDialog open={licensesOpen} onClose={() => setLicensesOpen(false)} />
      <SettingsDialog open={settingsOpen} onClose={() => setSettingsOpen(false)} themePref={theme.pref} onThemeChange={theme.setPref} />
    </div>
  );
}
