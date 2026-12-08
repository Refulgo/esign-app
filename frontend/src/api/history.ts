import { useEffect, useState } from "react";
import { Events } from "@wailsio/runtime";
import * as HistoryService from "../../bindings/github.com/Refulgo/esign-app/internal/services/historyservice";
import type { Entry as HistoryEntry } from "../../bindings/github.com/Refulgo/esign-app/internal/history/models";
import { HistoryChanged } from "../../bindings/events";

export type { HistoryEntry };

export const signingHistory = {
  /** Up to `limit` entries from `offset`, newest first, and how many there are in all. */
  page: async (offset: number, limit: number) => {
    const p = await HistoryService.Page(offset, limit);
    return { entries: p?.entries ?? [], total: p?.total ?? 0, problem: p?.problem ?? "" };
  },
  remove: (id: string) => HistoryService.Remove(id),
  clear: () => HistoryService.Clear(),
  /** Saves the history as CSV where the user chooses; false when cancelled. */
  exportCSV: () => HistoryService.ExportCSV(),
  /** Shows the file an entry wrote in Finder. */
  reveal: (id: string) => HistoryService.Reveal(id),
  /** Opens the file an entry wrote in a tab. */
  open: (id: string) => HistoryService.Open(id),
};

interface HistoryPage {
  entries: HistoryEntry[];
  total: number;
  /** Why the history cannot be read or recorded, or "". */
  problem: string;
}

const empty: HistoryPage = { entries: [], total: 0, problem: "" };

/** One page of the signing history (`limit` entries from `offset`), read again on history:changed; null until read. */
export function useSigningHistory(offset: number, limit: number): HistoryPage | null {
  const [page, setPage] = useState<HistoryPage | null>(null);
  useEffect(() => {
    let live = true;
    const reload = () =>
      void signingHistory.page(offset, limit).then(
        (p) => live && setPage(p),
        () => live && setPage(empty),
      );
    reload();
    const off = Events.On(HistoryChanged, reload);
    return () => {
      live = false;
      off();
    };
  }, [offset, limit]);
  return page;
}
