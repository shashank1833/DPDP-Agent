import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ConfirmDeleteDialog } from "../components/ConfirmDeleteDialog";
import {
  ApiError,
  deleteScan,
  formatApiError,
  getMe,
  listScans,
  uploadScanZip,
  type ScanSummary,
} from "../lib/api";

const ACTIVE_STATUSES = new Set(["queued", "fetching", "scanning"]);

function statusTone(scan: ScanSummary): string {
  if (scan.scanner_waiting) return "status-warning";
  if (scan.status === "complete") return "status-success";
  if (scan.status === "failed") return "status-danger";
  return "status-info";
}

function statusLabel(scan: ScanSummary): string {
  if (scan.scanner_waiting) return "waiting for scanner";
  return scan.status;
}

export function ScansPage() {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ScanSummary | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: getMe,
    retry: false,
  });

  const scansQuery = useQuery({
    queryKey: ["scans"],
    queryFn: listScans,
    enabled: Boolean(meQuery.data),
    refetchInterval: (query) => {
      const items = query.state.data;
      if (Array.isArray(items) && items.some((item) => ACTIVE_STATUSES.has(item.status))) {
        return 2000;
      }
      return false;
    },
  });

  const uploadMutation = useMutation({
    mutationFn: uploadScanZip,
    onSuccess: (created) => {
      setSelectedFile(null);
      setUploadError(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      queryClient.setQueryData(["scan", created.id], created);
    },
    onError: (err) => {
      setUploadError(formatApiError(err, "Upload failed."));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: deleteScan,
    onSuccess: () => {
      setPendingDelete(null);
      setDeleteError(null);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
    },
    onError: (err) => {
      setDeleteError(formatApiError(err, "Could not delete scan."));
    },
  });

  if (meQuery.isLoading) {
    return (
      <AppShell>
        <p className="text-sm text-muted" role="status">
          Checking session…
        </p>
      </AppShell>
    );
  }

  if (meQuery.isError && meQuery.error instanceof ApiError && meQuery.error.status === 401) {
    return <Navigate to="/login" replace />;
  }

  if (!meQuery.data) {
    return <Navigate to="/login" replace />;
  }

  function handleUpload(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedFile) {
      setUploadError("Choose a .zip archive before uploading.");
      return;
    }
    if (!selectedFile.name.toLowerCase().endsWith(".zip")) {
      setUploadError("Only .zip archives are supported.");
      return;
    }
    setUploadError(null);
    uploadMutation.mutate(selectedFile);
  }

  const scans = scansQuery.data || [];

  return (
    <AppShell user={meQuery.data}>
      <div className="grid gap-6">
        <section aria-labelledby="upload-heading" className="rounded-xl border border-border bg-surface p-5">
          <h1 id="upload-heading" className="font-serif text-3xl font-semibold">
            Source scans
          </h1>
          <p className="mt-2 max-w-reading text-sm text-muted">
            Upload a ZIP archive (max 10 MB compressed, 50 MB expanded). Scans run in an isolated container and
            report heuristic leads for human review.
          </p>

          {uploadError ? (
            <div className="notice notice-warning mt-4 text-sm" role="alert">
              {uploadError}
            </div>
          ) : null}

          <form className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end" onSubmit={handleUpload}>
            <div className="grid flex-1 gap-1">
              <label className="field-label text-sm" htmlFor="scan-file">
                Source code ZIP archive
              </label>
              <input
                ref={fileInputRef}
                id="scan-file"
                type="file"
                accept=".zip,application/zip"
                className="field py-2 text-sm"
                onChange={(event) => {
                  const file = event.target.files?.[0] || null;
                  setSelectedFile(file);
                  setUploadError(null);
                }}
              />
            </div>
            <button type="submit" className="button button-primary shrink-0" disabled={uploadMutation.isPending}>
              {uploadMutation.isPending ? "Uploading…" : "Upload ZIP"}
            </button>
          </form>
        </section>

        <section aria-labelledby="history-heading" className="grid gap-3">
          <h2 id="history-heading" className="font-serif text-2xl font-semibold">
            Your scans
          </h2>

          {scansQuery.isLoading ? (
            <p className="text-sm text-muted" role="status">
              Loading scans…
            </p>
          ) : scansQuery.isError ? (
            <div className="notice notice-warning text-sm" role="alert">
              {formatApiError(scansQuery.error, "Could not load scans.")}
            </div>
          ) : scans.length === 0 ? (
            <div className="rounded-xl border border-border bg-surface p-6 text-sm text-muted">
              No scans yet. Upload a synthetic source ZIP above to start your first review.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-border bg-surface">
              <table className="evidence-table">
                <thead>
                  <tr>
                    <th scope="col">File</th>
                    <th scope="col">Status</th>
                    <th scope="col">Findings</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => (
                    <tr key={scan.id}>
                      <th scope="row" className="max-w-[260px] break-all font-medium">
                        <Link className="focus-ring underline" to={`/scans/${scan.id}`}>
                          {scan.filename}
                        </Link>
                        {scan.scanner_waiting ? (
                          <p className="mt-1 text-xs font-normal text-warning">
                            {scan.status_message || "Scanner is temporarily unavailable; waiting to retry."}
                          </p>
                        ) : null}
                      </th>
                      <td data-label="Status">
                        <span className={`status-badge ${statusTone(scan)}`}>{statusLabel(scan)}</span>
                      </td>
                      <td data-label="Findings">
                        <span>{scan.finding_count}</span>
                        {scan.notice_count > 0 ? (
                          <span className="ml-2 text-xs text-muted">({scan.notice_count} notice{scan.notice_count === 1 ? "" : "s"})</span>
                        ) : null}
                      </td>
                      <td data-label="Actions">
                        <div className="flex flex-wrap gap-2">
                          <Link
                            className="button button-secondary focus-ring min-h-[36px] px-3 py-1 text-sm"
                            to={`/scans/${scan.id}`}
                          >
                            Open
                          </Link>
                          <button
                            type="button"
                            className="button button-ghost focus-ring min-h-[36px] px-3 py-1 text-sm text-danger"
                            aria-label={`Delete scan ${scan.filename}`}
                            onClick={() => {
                              setDeleteError(null);
                              setPendingDelete(scan);
                            }}
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <ConfirmDeleteDialog
        open={Boolean(pendingDelete)}
        filename={pendingDelete?.filename || ""}
        isDeleting={deleteMutation.isPending}
        error={deleteError}
        onCancel={() => {
          setPendingDelete(null);
          setDeleteError(null);
        }}
        onConfirm={() => {
          if (pendingDelete) {
            deleteMutation.mutate(pendingDelete.id);
          }
        }}
      />
    </AppShell>
  );
}
