import { useEffect, useId, useRef } from "react";

interface ConfirmDisconnectDialogProps {
  open: boolean;
  accountLogin: string;
  isDisconnecting: boolean;
  error?: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmDisconnectDialog({
  open,
  accountLogin,
  isDisconnecting,
  error,
  onCancel,
  onConfirm,
}: ConfirmDisconnectDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const headingId = useId();
  const descriptionId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
      cancelRef.current?.focus();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={headingId}
      aria-describedby={descriptionId}
      className="w-[min(calc(100vw-2rem),28rem)] rounded-xl border border-border bg-surface p-5 text-ink shadow-xl backdrop:bg-black/50"
      onCancel={(event) => {
        event.preventDefault();
        if (!isDisconnecting) {
          onCancel();
        }
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !isDisconnecting) {
          event.preventDefault();
          onCancel();
        }
      }}
    >
      <h2 id={headingId} className="break-all font-serif text-xl font-semibold">
        Disconnect “{accountLogin}”?
      </h2>
      <p id={descriptionId} className="mt-2 text-sm text-muted">
        This removes the connected repositories for this installation and cancels any queued or running scans. Past completed scan reports are preserved.
      </p>
      {error ? (
        <div className="notice notice-warning mt-3 text-sm" role="alert">
          {error}
        </div>
      ) : null}
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <button
          ref={cancelRef}
          type="button"
          className="button button-secondary focus-ring min-h-[40px] px-4 py-1 text-sm"
          disabled={isDisconnecting}
          onClick={onCancel}
        >
          Cancel
        </button>
        <button
          type="button"
          className="button button-danger focus-ring min-h-[40px] px-4 py-1 text-sm"
          disabled={isDisconnecting}
          onClick={onConfirm}
        >
          {isDisconnecting ? "Disconnecting…" : "Disconnect installation"}
        </button>
      </div>
    </dialog>
  );
}
