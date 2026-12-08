import notices from "../legal/THIRD_PARTY_NOTICES.txt?raw";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { FileText } from "./ui/icons";

/**
 * The licenses of the third-party software the app includes (THIRD_PARTY_NOTICES.txt, written by task notices),
 * from Settings › About and Help › Open-Source Licenses….
 */
export function LicensesDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Dialog
      open={open}
      onClose={onClose}
      className="max-w-2xl"
      icon={<FileText className="mt-0.5 size-6 text-accent" />}
      title="Open-Source Licenses"
      subtitle="The software Refulgo eSign includes, and its licenses"
      footer={
        <>
          <span className="flex-1" />
          <Button size="sm" variant="primary" onClick={onClose}>
            Done
          </Button>
        </>
      }
    >
      <pre className="cursor-text select-text px-5 py-4 font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-fg">{notices}</pre>
    </Dialog>
  );
}
