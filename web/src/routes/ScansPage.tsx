import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate, useLocation, useSearchParams } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ConfirmDeleteDialog } from "../components/ConfirmDeleteDialog";
import {
  ApiError,
  deleteScan,
  formatApiError,
  getMe,
  listOrganisations,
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
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusHeadingAfterDelete = useRef(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ScanSummary | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: getMe,
    retry: false,
  });

  const orgsQuery = useQuery({
    queryKey: ["organisations"],
    queryFn: listOrganisations,
    enabled: Boolean(meQuery.data),
  });

  const orgs = orgsQuery.data || [];
  const requestedOrgParam = searchParams.get("org");
  const requestedOrgId = requestedOrgParam && /^\d+$/.test(requestedOrgParam) ? Number(requestedOrgParam) : null;
  // Explicitly default to the user's personal organisation (not simply the first item in the list).
  const activeOrgId =
    (requestedOrgId && orgs.some((org) => org.id === requestedOrgId) ? requestedOrgId : null) ??
    meQuery.data?.personal_org_id ??
    null;
  const activeOrg = orgs.find((org) => org.id === activeOrgId) || null;
  const canManageScans = activeOrg?.role === "owner";

  useEffect(() => {
    const state = location.state as { focusHeading?: boolean } | null;
    if (state?.focusHeading) {
      headingRef.current?.focus();
    }
  }, [location.state]);

  useEffect(() => {
    if (!pendingDelete && focusHeadingAfterDelete.current) {
      focusHeadingAfterDelete.current = false;
      // Wait one macrotask so the native dialog finishes closing before moving focus.
      const timer = window.setTimeout(() => headingRef.current?.focus(), 0);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [pendingDelete]);

  const scansQuery = useQuery({
    queryKey: ["scans", activeOrgId],
    queryFn: () => listScans(activeOrgId ?? undefined),
    enabled: Boolean(meQuery.data) && activeOrgId !== null,
    refetchInterval: (query) => {
      const items = query.state.data;
      if (Array.isArray(items) && items.some((item) => ACTIVE_STATUSES.has(item.status))) {
        return 2000;
      }
      return false;
    },
  });

  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadScanZip(file, activeOrgId ?? undefined),
    onSuccess: (created) => {
      setSelectedFile(null);
      setUploadError(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      queryClient.invalidateQueries({ queryKey: ["scans", activeOrgId] });
      queryClient.setQueryData(["scan", created.id], created);
    },
    onError: (err) => {
      setUploadError(formatApiError(err, "Upload failed."));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: deleteScan,
    onSuccess: () => {
      focusHeadingAfterDelete.current = true;
      setPendingDelete(null);
      setDeleteError(null);
      queryClient.invalidateQueries({ queryKey: ["scans", activeOrgId] });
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
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <h1 id="upload-heading" ref={headingRef} tabIndex={-1} className="focus-ring font-serif text-3xl font-semibold">
                Source scans
              </h1>
              <p className="mt-2 max-w-reading text-sm text-muted">
                Scans run in an isolated container and report heuristic leads for human review.
              </p>
            </div>
            {orgs.length > 0 ? (
              <div className="grid min-w-[210px] gap-1">
                <label className="field-label text-xs" htmlFor="org-selector">
                  Organisation
                </label>
                <select
                  id="org-selector"
                  className="field min-h-[40px] py-1 text-sm"
                  value={activeOrgId ?? ""}
                  onChange={(event) => {
                    const nextId = Number(event.target.value);
                    setSearchParams(nextId === meQuery.data.personal_org_id ? {} : { org: String(nextId) });
                    setUploadError(null);
                  }}
                >
                  {orgs.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.is_personal ? `${org.name} (personal)` : org.name} — {org.role}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
          </div>

          {canManageScans ? (
            <>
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
            </>
          ) : activeOrg ? (
            <p className="notice notice-info mt-4 text-sm" role="status">
              Reviewer access: you can view and review findings in this organisation, but cannot upload or delete scans.
            </p>
          ) : null}
        </section>

        <section aria-labelledby="history-heading" className="grid gap-3">
          <h2 id="history-heading" className="font-serif text-2xl font-semibold">
            {activeOrg && !activeOrg.is_personal ? `${activeOrg.name} scans` : "Your scans"}
          </h2>

          {scansQuery.isLoading || orgsQuery.isLoading ? (
            <p className="text-sm text-muted" role="status">
              Loading scans…
            </p>
          ) : scansQuery.isError ? (
            <div className="notice notice-warning text-sm" role="alert">
              {formatApiError(scansQuery.error, "Could not load scans.")}
            </div>
          ) : scans.length === 0 ? (
            <div className="rounded-xl border border-border bg-surface p-6 text-sm text-muted">
              No scans yet. {canManageScans ? "Upload a synthetic source ZIP above to start your first review." : "Ask an organisation owner to upload a scan."}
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
                          {canManageScans ? (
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
                          ) : null}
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
