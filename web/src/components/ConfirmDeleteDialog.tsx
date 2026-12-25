import { useEffect, useId, useRef } from "react";

interface ConfirmDeleteDialogProps {
  open: boolean;
  filename: string;
  isDeleting: boolean;
  error?: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmDeleteDialog({
  open,
  filename,
  isDeleting,
  error,
  onCancel,
  onConfirm,
}: ConfirmDeleteDialogProps) {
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

  if (!open) {
    return null;
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={headingId}
      aria-describedby={descriptionId}
      className="w-[min(calc(100vw-2rem),28rem)] rounded-xl border border-border bg-surface p-5 text-ink shadow-xl backdrop:bg-black/50"
      onCancel={(event) => {
        event.preventDefault();
        if (!isDeleting) {
          onCancel();
        }
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !isDeleting) {
          event.preventDefault();
          onCancel();
        }
      }}
    >
      <h2 id={headingId} className="break-all font-serif text-xl font-semibold">
        Delete “{filename}”?
      </h2>
      <p id={descriptionId} className="mt-2 text-sm text-muted">
        This permanently deletes the scan, its findings, and all saved review notes. This action cannot be undone.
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
          disabled={isDeleting}
          onClick={onCancel}
        >
          Cancel
        </button>
        <button
          type="button"
          className="button button-danger focus-ring min-h-[40px] px-4 py-1 text-sm"
          disabled={isDeleting}
          onClick={onConfirm}
        >
          {isDeleting ? "Deleting…" : "Delete scan"}
        </button>
      </div>
    </dialog>
  );
}
