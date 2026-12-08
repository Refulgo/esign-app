// Passwords the user gave for encrypted documents in this session, kept in
// memory only. PDF.js tries a document's own (those given for it), and the
// others only once Go has opened the document with the passwords it keeps
// for its protection (a copy the app made of a document unlocked): a
// document that merely shares a password still asks for it.
import { useSyncExternalStore } from "react";
import { openedByGo } from "./validation";

let known: string[] = [];
// The passwords given for, or that opened, each document (by id), latest first.
const byDoc = new Map<string, string[]>();
let version = 0;
const listeners = new Set<() => void>();

const first = (pw: string, list: string[]) => [pw, ...list.filter((p) => p !== pw)];

export const passwords = {
  /** The passwords to try for a document. */
  forDoc: (id: string) => {
    const own = byDoc.get(id) ?? [];
    return openedByGo(id) ? [...own, ...known.filter((p) => !own.includes(p))] : [...own];
  },
  /** Records the password that opened a document. */
  opened: (id: string, pw: string) => byDoc.set(id, first(pw, byDoc.get(id) ?? [])),
  /** Remembers a password that opened a document (id), or that protects a copy being made (none). */
  remember(pw: string, id?: string) {
    if (!pw) return;
    if (id) passwords.opened(id, pw);
    known = first(pw, known);
    version++;
    listeners.forEach((l) => l());
  },
  /** Forgets a closed document's passwords. */
  forget: (id: string) => byDoc.delete(id),
};

/** Changes whenever a password is remembered, so a document that asked for one is loaded again. */
export function usePasswordsVersion(): number {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => version,
  );
}
