import { useEffect, useMemo, useState } from "react";
import { signing, type IdentityInfo } from "../api";
import { formatDate } from "../format";
import { Button, IconButton, cx } from "./ui/Button";
import { QualifiedBadge } from "./ui/Status";
import { Loader, Plus, Trash } from "./ui/icons";
import { Banner } from "./ui/Banner";
import { SectionLabel } from "./Rail";

const sourceTitle: Record<string, string> = {
  token: "Tokens",
  keychain: "Keychain",
  p12: "Identity files",
};

/** The signing identities of every source, with the one chosen (a usable token first by default). */
export function useIdentities(onError: (e: unknown) => void) {
  const [ids, setIds] = useState<IdentityInfo[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  useEffect(() => {
    signing.identities().then(
      ({ identities: list, warnings }) => {
        setIds(list);
        setWarnings(warnings);
        setSelected((cur) => (cur && list.some((i) => i.id === cur) ? cur : (list.find((i) => !i.problem && i.source === "token") ?? list.find((i) => !i.problem))?.id ?? null));
      },
      (e) => {
        setIds([]);
        onError(e);
      },
    );
  }, []); // once; onError is a sink

  const identity = ids?.find((i) => i.id === selected) ?? null;
  return { ids, setIds, selected, setSelected, identity, warnings, onError };
}

export type Identities = ReturnType<typeof useIdentities>;

/** "Sign as": the identities grouped by source, with adding and removing .p12 files. */
export function IdentityPicker({ picker, disabled, onSelect }: { picker: Identities; disabled: boolean; onSelect?: (i: IdentityInfo) => void }) {
  const { ids, setIds, selected, setSelected, warnings, onError } = picker;
  const groups = useMemo(() => {
    const g = new Map<string, IdentityInfo[]>();
    for (const i of ids ?? []) g.set(i.source, [...(g.get(i.source) ?? []), i]);
    return [...g.entries()];
  }, [ids]);
  const add = () => signing.importP12().then((added) => added && setIds((list) => (list?.some((i) => i.id === added.id) ? list : [...(list ?? []), added])), onError);
  const forget = (id: string) =>
    signing.forget(id).then(() => {
      setIds((list) => list?.filter((x) => x.id !== id) ?? null);
      setSelected((cur) => (cur === id ? null : cur));
    }, onError);

  return (
    <section>
      <div className="mb-2 flex h-7 items-center justify-between">
        <SectionLabel>Sign as</SectionLabel>
        <Button size="sm" variant="ghost" disabled={disabled} onClick={add}>
          <Plus className="size-3.5" />
          Add identity file
        </Button>
      </div>
      {ids === null ? (
        <p className="flex items-center gap-2 rounded-xl bg-surface-2 px-4 py-3 text-fg-muted">
          <Loader className="size-4 animate-spin" /> Looking for signing identities…
        </p>
      ) : ids.length === 0 ? (
        <p className="rounded-xl bg-surface-2 px-4 py-3 text-xs text-fg-muted">No signing identities found. Plug in your token, or add a .p12 identity file.</p>
      ) : (
        <div className="space-y-3">
          {groups.map(([source, list]) => (
            <div key={source}>
              <p className="mb-1 text-[11px] font-medium text-fg-muted">{sourceTitle[source] ?? source}</p>
              <div className="divide-y divide-line overflow-hidden rounded-xl bg-surface-2">
                {list.map((i) => (
                  <IdentityRow
                    key={i.id}
                    identity={i}
                    selected={i.id === selected}
                    disabled={disabled}
                    onSelect={() => {
                      setSelected(i.id);
                      onSelect?.(i);
                    }}
                    onForget={i.source === "p12" ? () => forget(i.id) : undefined}
                  />
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
      {warnings.length > 0 && (
        <div className="mt-2 space-y-2">
          {warnings.map((w) => (
            <Banner key={w} tone="warn">
              {w}
            </Banner>
          ))}
        </div>
      )}
    </section>
  );
}

function IdentityRow({ identity: i, selected, disabled, onSelect, onForget }: { identity: IdentityInfo; selected: boolean; disabled: boolean; onSelect: () => void; onForget?: () => void }) {
  const unusable = !!i.problem;
  return (
    <div className={cx("flex items-center gap-3 px-4 py-2.5", selected && "bg-accent/8")}>
      <button type="button" disabled={disabled || unusable} onClick={onSelect} className="flex min-w-0 flex-1 items-center gap-3 text-left disabled:opacity-50">
        <span className={cx("size-4 shrink-0 rounded-full border-2", selected ? "border-accent bg-accent shadow-[inset_0_0_0_2px_var(--c-bg)]" : "border-line")} />
        <span className="min-w-0 flex-1">
          <span className="flex items-center gap-2">
            <span className="truncate font-medium">{i.name || i.label}</span>
            {i.qualified && <QualifiedBadge level={i.qualified} />}
          </span>
          <span className="block truncate text-xs text-fg-muted">
            {i.name ? `${i.issuer} · valid until ${formatDate(i.validTo)}${i.source !== "keychain" && i.label ? ` · ${i.label}` : ""}` : "Opens with its password"}
          </span>
          {(i.problem || i.warning) && <span className={cx("block text-xs", i.problem ? "text-invalid" : "text-warning")}>{i.problem || i.warning}</span>}
        </span>
      </button>
      {onForget && (
        <IconButton label="Remove from the list" disabled={disabled} onClick={onForget}>
          <Trash className="size-4" />
        </IconButton>
      )}
    </div>
  );
}

