import { Banner } from "./ui/Banner";

/** Said after signing when the signing history is kept but could not record what was just done. */
export function NotRecorded({ what }: { what: string }) {
  return <Banner tone="warn">{what} could not be added to the signing history. Settings › Signing history says why.</Banner>;
}
