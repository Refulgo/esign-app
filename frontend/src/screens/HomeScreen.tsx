import { useEffect, useState } from "react";
import { Browser } from "@wailsio/runtime";
import { settings, thumbUrl, type RecentFile } from "../api";
import { formatRelative } from "../format";
import { Button } from "../components/ui/Button";
import { Kbd } from "../components/ui/controls";
import { Logo, Upload } from "../components/ui/icons";
import { SectionLabel } from "../components/Rail";

interface Props {
  onOpenDialog: () => void;
  onOpenPath: (path: string) => void;
  onSignSeveral: () => void;
  onMerge: () => void;
  onError: (e: unknown) => void;
}

// Files are dropped anywhere on the window (App marks the root as the Wails
// drop target); the drop zone lights up through the file-drop-target-active
// class Wails puts on that root while a file hovers.
export function HomeScreen({ onOpenDialog, onOpenPath, onSignSeveral, onMerge, onError }: Props) {
  const [recent, setRecent] = useState<RecentFile[] | null>(null);
  const [sourceUrl, setSourceUrl] = useState("");

  useEffect(() => {
    settings.recent().then(setRecent, () => setRecent([]));
    settings.about().then((a) => setSourceUrl(a.sourceUrl), () => {});
  }, []);

  return (
    <div className="h-full px-12">
      <div className="scroll-thin h-full overflow-y-auto rounded-t-2xl border border-b-0 border-line bg-bg">
        <div className="mx-auto max-w-4xl px-10 py-12">
          <div className="flex items-center gap-3">
            <Logo className="size-12 shrink-0" />
            <div>
              <h1 className="text-2xl leading-tight font-semibold tracking-tight">Refulgo eSign</h1>
              <p className="text-fg-muted">Open a PDF to verify its signatures against your trusted certificates.</p>
            </div>
          </div>

          <div className="group mt-8 flex items-center gap-5 rounded-2xl border border-dashed border-line bg-surface-2/50 p-6 transition-colors in-[.file-drop-target-active]:border-accent in-[.file-drop-target-active]:bg-accent/5">
            <span className="inline-flex size-12 shrink-0 items-center justify-center rounded-xl bg-bg text-accent ring-1 ring-line transition-colors in-[.file-drop-target-active]:bg-accent in-[.file-drop-target-active]:text-white">
              <Upload className="size-5" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="font-medium">Drop a PDF here</p>
              <p className="text-xs text-fg-muted">or choose a file from your computer</p>
            </div>
            <span className="flex items-center gap-1">
              <Kbd>⌘</Kbd>
              <Kbd>O</Kbd>
            </span>
            <Button onClick={onMerge}>Merge PDFs</Button>
            <Button onClick={onSignSeveral}>Sign several</Button>
            <Button variant="primary" onClick={onOpenDialog}>
              Open PDF
            </Button>
          </div>

          {recent && recent.length > 0 && (
            <>
              <div className="mt-10 mb-3 flex h-7 items-center justify-between">
                <SectionLabel>Recent</SectionLabel>
                <Button size="sm" variant="ghost" onClick={() => settings.clearRecent().then(() => setRecent([]), onError)}>
                  Clear
                </Button>
              </div>
              <div className="grid grid-cols-[repeat(auto-fill,minmax(190px,1fr))] gap-4">
                {recent.map((f) => (
                  <button
                    key={f.path}
                    type="button"
                    title={f.path}
                    onClick={() => onOpenPath(f.path)}
                    className="group overflow-hidden rounded-xl border border-line text-left transition-colors hover:border-fg-muted/30"
                  >
                    <span className="flex h-32 items-end justify-center overflow-hidden bg-surface-2 pt-5">
                      {f.hasThumb ? (
                        <img
                          src={thumbUrl(f)}
                          alt=""
                          className="w-[52%] rounded-t-sm bg-white object-cover object-top shadow-sm transition-transform group-hover:-translate-y-0.5"
                        />
                      ) : (
                        <span className="block h-full w-[52%] rounded-t-sm bg-white px-[9%] pt-[10%] shadow-sm transition-transform group-hover:-translate-y-0.5">
                          <span className="mb-2 block h-1 w-2/3 rounded-full bg-zinc-700/70" />
                          {[100, 90, 100, 70, 95].map((w, i) => (
                            <span key={i} className="mb-1.5 block h-0.75 rounded-full bg-zinc-200" style={{ width: `${w}%` }} />
                          ))}
                        </span>
                      )}
                    </span>
                    <span className="block p-3">
                      <span className="block truncate font-medium">{f.name}</span>
                      <span className="mt-1 block truncate text-xs text-fg-muted">{formatRelative(f.openedAt)}</span>
                    </span>
                  </button>
                ))}
              </div>
            </>
          )}

          <p className="mt-12 text-center text-xs text-fg-muted">
            Refulgo eSign is open source, under the Apache License 2.0.
            {sourceUrl && (
              <>
                {" "}
                <button type="button" className="text-accent underline underline-offset-2 hover:text-accent-hover" onClick={() => Browser.OpenURL(sourceUrl).catch(onError)}>
                  View the source code
                </button>
              </>
            )}
          </p>
        </div>
      </div>
    </div>
  );
}
