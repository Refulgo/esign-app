import { useEffect, useState } from "react";
import { Events } from "@wailsio/runtime";
import * as UpdateService from "../../bindings/github.com/Refulgo/esign-app/internal/services/updateservice";
import type { UpdateStatus } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import type { Release } from "../../bindings/github.com/Refulgo/esign-app/internal/update/models";
import { UpdateStatus as UpdateStatusEvent } from "../../bindings/events";

export type { UpdateStatus, Release };

export const updates = {
  /** Reads the release feed now, whether automatic checks are on or not. */
  check: () => UpdateService.Check(),
  /** Downloads the release's disk image into Downloads, checked; progress comes through useUpdate. */
  download: () => UpdateService.Download(),
  cancelDownload: () => UpdateService.CancelDownload(),
  /** No notice for this version (a later one shows again). */
  skip: (version: string) => UpdateService.Skip(version),
  /** Opens the downloaded disk image (macOS mounts it). */
  openDownload: () => UpdateService.OpenDownload(),
  revealDownload: () => UpdateService.RevealDownload(),
};

let current: UpdateStatus | null = null;
const listeners = new Set<(s: UpdateStatus) => void>();
let started = false;

function start() {
  if (started) return;
  started = true;
  const set = (s: UpdateStatus | null) => {
    if (!s) return;
    current = s;
    listeners.forEach((fn) => fn(s));
  };
  // Subscribe first, so no event is missed; the Status answer only counts
  // when no event (newer than it) came first.
  let heard = false;
  Events.On(UpdateStatusEvent, (e) => {
    heard = true;
    set(e.data);
  });
  UpdateService.Status().then((s) => heard || set(s), () => {});
}

/** The update state, kept current by update:status. */
export function useUpdate(): UpdateStatus | null {
  const [status, setStatus] = useState(current);
  useEffect(() => {
    start();
    listeners.add(setStatus);
    return () => {
      listeners.delete(setStatus);
    };
  }, []);
  return status;
}
