import { useUnsaved, useUpdate, useValidation, type DocumentMeta } from "../api";
import type { ThemePref } from "../theme/useTheme";
import { IconButton, cx } from "./ui/Button";
import { StatusIcon } from "./ui/Status";
import { Download, Home, Monitor, Moon, Plus, Settings, Sun, X } from "./ui/icons";
import { updateNoticed } from "./UpdateDialog";

interface Props {
  docs: DocumentMeta[];
  active: string;
  onSelect: (id: string) => void;
  onClose: (id: string) => void;
  onHome: () => void;
  themePref: ThemePref;
  onCycleTheme: () => void;
  onSettings: () => void;
  onUpdate: () => void;
}

const themeIcon = { system: Monitor, light: Sun, dark: Moon };

/**
 * Window title bar with document tabs. It is the window drag region; the left
 * padding leaves room for the macOS traffic lights (hidden-inset title bar).
 */
export function TabBar({ docs, active, onSelect, onClose, onHome, themePref, onCycleTheme, onSettings, onUpdate }: Props) {
  const ThemeIcon = themeIcon[themePref];
  const update = useUpdate();
  return (
    <div className="drag flex h-12 shrink-0 items-center gap-1 pr-3 pl-21">
      <IconButton label="Home" active={active === "home"} onClick={onHome}>
        <Home />
      </IconButton>
      <span className="mx-1.5 h-4 w-px shrink-0 bg-line" />

      <div className="flex min-w-0 items-center gap-1">
        {docs.map((d) => {
          const on = active === d.id;
          return (
            <div
              key={d.id}
              className={cx(
                "no-drag group flex h-8 max-w-56 min-w-0 items-center gap-2 rounded-lg pr-1 pl-2.5 transition-colors",
                on ? "bg-bg text-fg shadow-xs ring-1 ring-line" : "text-fg-muted hover:bg-surface-2 hover:text-fg",
              )}
            >
              <button type="button" onClick={() => onSelect(d.id)} className="flex min-w-0 items-center gap-2" title={d.name}>
                <TabStatus id={d.id} />
                <span className="truncate">{d.name.replace(/\.pdf$/i, "")}</span>
                <UnsavedDot id={d.id} />
              </button>
              <button
                type="button"
                aria-label={`Close ${d.name}`}
                onClick={() => onClose(d.id)}
                className={cx(
                  "inline-flex size-5 shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg",
                  !on && "opacity-0 group-hover:opacity-100",
                )}
              >
                <X className="size-3" strokeWidth={2} />
              </button>
            </div>
          );
        })}
      </div>

      <IconButton label="Open file" onClick={onHome}>
        <Plus />
      </IconButton>

      <div className="flex-1" />

      {updateNoticed(update) && (
        <button
          type="button"
          onClick={onUpdate}
          title={`Refulgo eSign ${update?.available?.version} is available`}
          className="no-drag mr-1 inline-flex h-7 shrink-0 items-center gap-1.5 rounded-lg bg-accent/10 px-2.5 text-xs font-medium text-accent hover:bg-accent/15"
        >
          <Download className="size-3.5" />
          Update available
        </button>
      )}

      <IconButton label={`Theme: ${themePref[0].toUpperCase()}${themePref.slice(1)}`} onClick={onCycleTheme}>
        <ThemeIcon />
      </IconButton>
      <IconButton label="Settings" onClick={onSettings}>
        <Settings />
      </IconButton>
    </div>
  );
}

function TabStatus({ id }: { id: string }) {
  return <StatusIcon status={useValidation(id)?.status ?? "checking"} className="size-3.5" />;
}

/** A dot after the name while the document has unsaved changes. */
function UnsavedDot({ id }: { id: string }) {
  if (!useUnsaved(id)) return null;
  return <span role="img" aria-label="Unsaved changes" title="Unsaved changes" className="size-1.5 shrink-0 rounded-full bg-fg-muted" />;
}
