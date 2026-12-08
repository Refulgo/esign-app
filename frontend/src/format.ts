// Display formatting for dates and sizes. Go sends ISO timestamps; PDF dates
// arrive as Date objects from PDF.js.

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const dateTimeFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function toDate(v?: string | Date | null): Date | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v);
  return isNaN(d.getTime()) || d.getFullYear() < 1900 ? null : d;
}

/** The last part of a path: a file's name. */
export const fileName = (path: string) => path.split("/").pop() ?? path;

export function formatDate(v?: string | Date | null): string {
  const d = toDate(v);
  return d ? dateFmt.format(d) : "—";
}

export function formatDateTime(v?: string | Date | null): string {
  const d = toDate(v);
  return d ? dateTimeFmt.format(d) : "—";
}

/** "Today, 10:24", "Yesterday", or a short date. */
export function formatRelative(v?: string | Date | null): string {
  const d = toDate(v);
  if (!d) return "—";
  const days = Math.floor((startOfDay(new Date()) - startOfDay(d)) / 86_400_000);
  if (days === 0) return `Today, ${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`;
  if (days === 1) return "Yesterday";
  return dateFmt.format(d);
}

function startOfDay(d: Date) {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u]}`;
}

/** Message text from anything thrown (Error, Wails call error, string). */
export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : typeof e === "object" && e && "message" in e ? String((e as { message: unknown }).message) : String(e);
}
