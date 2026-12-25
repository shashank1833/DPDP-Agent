import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ConfirmDeleteDialog } from "../components/ConfirmDeleteDialog";
import {
  ApiError,
  deleteScan,
  downloadScanReport,
  formatApiError,
  getMe,
  getScan,
  listOrganisations,
  reviewFinding,
  type Finding,
} from "../lib/api";

const ACTIVE_STATUSES = new Set(["queued", "fetching", "scanning"]);

function severityTone(severity: Finding["severity"]): string {
  if (severity === "high") return "status-danger";
  if (severity === "medium") return "status-warning";
  return "status-info";
}

async function triggerReportDownload(scanId: number): Promise<void> {
  const blob = await downloadScanReport(scanId);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `dpdp-scan-${scanId}-report.json`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function FindingCard({
  scanId,
  finding,
  onUpdated,
}: {
  scanId: number;
  finding: Finding;
  onUpdated: () => void;
}) {
  const [status, setStatus] = useState<Finding["status"]>(finding.status);
  const [note, setNote] = useState(finding.review_note || "");
  const [savedMessage, setSavedMessage] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: () => reviewFinding(scanId, finding.id, status, note),
    onSuccess: () => {
      setSavedMessage("Decision saved.");
      onUpdated();
    },
  });

  return (
    <article className="finding-card grid gap-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <h3 className="break-words text-lg font-semibold">{finding.title}</h3>
          <p className="mt-1 break-all text-xs text-muted">
            <code>
              {finding.file}:{finding.line}
            </code>
          </p>
        </div>
        <span className={`status-badge shrink-0 ${severityTone(finding.severity)}`}>{finding.severity}</span>
      </div>

      <p className="max-w-reading text-sm text-ink">{finding.explanation}</p>

      <div className="grid gap-3 border-t border-border pt-3 sm:grid-cols-[180px_1fr]">
        <div className="grid gap-1">
          <label className="field-label text-xs" htmlFor={`status-${finding.id}`}>
            Review status
          </label>
          <select
            id={`status-${finding.id}`}
            className="field min-h-[40px] py-1 text-sm"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value as Finding["status"]);
              setSavedMessage(null);
            }}
          >
            <option value="needs_review">Needs review</option>
            <option value="confirmed">Confirmed</option>
            <option value="not_applicable">Not applicable</option>
          </select>
        </div>
        <div className="grid gap-1">
          <label className="field-label text-xs" htmlFor={`note-${finding.id}`}>
            Review note
          </label>
          <textarea
            id={`note-${finding.id}`}
            rows={2}
            maxLength={1000}
            className="field min-h-[40px] text-sm"
            value={note}
            placeholder="Record why this finding matters or can be dismissed."
            onChange={(event) => {
              setNote(event.target.value);
              setSavedMessage(null);
            }}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          className="button button-primary min-h-[38px] px-3 py-1 text-sm"
          disabled={mutation.isPending}
          onClick={() => mutation.mutate()}
        >
          {mutation.isPending ? "Saving…" : "Save decision"}
        </button>
        {savedMessage ? (
          <span className="text-sm text-success" role="status">
            {savedMessage}
          </span>
        ) : null}
        {mutation.isError ? (
          <span className="text-sm text-danger" role="alert">
            {formatApiError(mutation.error, "Could not save review decision.")}
          </span>
        ) : null}
      </div>
    </article>
  );
}

export function ScanDetailPage() {
  const { id } = useParams();
  const scanId = Number(id);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<"all" | Finding["status"]>("all");
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });

  const orgsQuery = useQuery({
    queryKey: ["organisations"],
    queryFn: listOrganisations,
    enabled: Boolean(meQuery.data),
  });

  const scanQuery = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => getScan(scanId),
    enabled: Boolean(meQuery.data) && Number.isInteger(scanId) && scanId > 0,
    refetchInterval: (query) => {
      const data = query.state.data;
      if (data && ACTIVE_STATUSES.has(data.status)) {
        return 2000;
      }
      return false;
    },
  });

  const scan = scanQuery.data;
  const activeOrg = (orgsQuery.data || []).find((org) => org.id === scan?.org_id) || null;
  const canDelete = activeOrg?.role === "owner";

  const deleteMutation = useMutation({
    mutationFn: () => deleteScan(scanId),
    onSuccess: () => {
      setConfirmDeleteOpen(false);
      setDeleteError(null);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      const target =
        scan && scan.org_id !== meQuery.data?.personal_org_id ? `/scans?org=${scan.org_id}` : "/scans";
      navigate(target, { state: { focusHeading: true } });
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

  if (!meQuery.data) {
    return <Navigate to="/login" replace />;
  }

  if (!Number.isInteger(scanId) || scanId <= 0) {
    return (
      <AppShell user={meQuery.data}>
        <p className="notice notice-warning text-sm" role="alert">
          Invalid scan ID.
        </p>
      </AppShell>
    );
  }

  const visibleFindings = scan
    ? scan.findings.filter((item) => filter === "all" || item.status === filter)
    : [];
  const backHref =
    scan && scan.org_id !== meQuery.data.personal_org_id ? `/scans?org=${scan.org_id}` : "/scans";

  return (
    <AppShell user={meQuery.data}>
      <div className="grid gap-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link className="focus-ring text-sm underline" to={backHref}>
            ← Back to scans
          </Link>
          <div className="flex flex-wrap gap-2">
            {scan && scan.status === "complete" ? (
              <button
                type="button"
                className="button button-secondary min-h-[38px] px-3 py-1 text-sm"
                disabled={downloading}
                onClick={async () => {
                  setDownloading(true);
                  setReportError(null);
                  try {
                    await triggerReportDownload(scan.id);
                  } catch (err) {
                    setReportError(formatApiError(err, "Could not download report."));
                  } finally {
                    setDownloading(false);
                  }
                }}
              >
                {downloading ? "Downloading…" : "Download report"}
              </button>
            ) : null}
            {scan && canDelete ? (
              <button
                type="button"
                className="button button-secondary min-h-[38px] px-3 py-1 text-sm text-danger"
                onClick={() => {
                  setDeleteError(null);
                  setConfirmDeleteOpen(true);
                }}
              >
                Delete scan
              </button>
            ) : null}
          </div>
        </div>

        {reportError ? (
          <div className="notice notice-warning text-sm" role="alert">
            {reportError}
          </div>
        ) : null}

        {scanQuery.isLoading ? (
          <p className="text-sm text-muted" role="status">
            Loading scan…
          </p>
        ) : scanQuery.isError ? (
          <div className="notice notice-warning text-sm" role="alert">
            {scanQuery.error instanceof ApiError && scanQuery.error.status === 404
              ? "Scan not found."
              : formatApiError(scanQuery.error, "Could not load scan.")}
          </div>
        ) : scan ? (
          <>
            <section className="rounded-xl border border-border bg-surface p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <p className="eyebrow">Scan #{scan.id}</p>
                  <h1 className="mt-1 break-all font-serif text-3xl font-semibold">{scan.filename}</h1>
                </div>
                <span
                  className={`status-badge shrink-0 ${
                    scan.scanner_waiting
                      ? "status-warning"
                      : scan.status === "complete"
                        ? "status-success"
                        : scan.status === "failed"
                          ? "status-danger"
                          : "status-info"
                  }`}
                  aria-live="polite"
                >
                  {scan.scanner_waiting ? "waiting for scanner" : scan.status}
                </span>
              </div>

              <p className="mt-3 text-sm text-muted">
                {scan.finding_count} finding{scan.finding_count === 1 ? "" : "s"}
                {scan.notice_count > 0 ? ` · ${scan.notice_count} notice${scan.notice_count === 1 ? "" : "s"}` : ""}
              </p>

              {scan.scanner_waiting ? (
                <div className="notice notice-warning mt-4 text-sm" role="status" aria-live="polite">
                  <strong>Waiting for scanner:</strong>{" "}
                  {scan.status_message ||
                    "The scanner is temporarily unavailable. Your scan remains queued and will retry automatically without using up attempts."}
                </div>
              ) : null}

              {scan.error ? (
                <div className="notice notice-warning mt-4 text-sm" role="alert">
                  <strong>Scan failed:</strong> {scan.error}
                </div>
              ) : null}

              {ACTIVE_STATUSES.has(scan.status) && !scan.scanner_waiting ? (
                <p className="notice notice-info mt-4 text-sm" role="status" aria-live="polite">
                  Scan is in progress ({scan.status}). This page refreshes automatically.
                </p>
              ) : null}
            </section>

            {scan.notices.length > 0 ? (
              <section aria-label="Scan notices" className="grid gap-3">
                <h2 className="font-serif text-xl font-semibold">Notices</h2>
                {scan.notices.map((notice) => (
                  <div key={notice.id} className="notice notice-info grid gap-1 text-sm">
                    <strong className="break-words">{notice.title}</strong>
                    <p className="m-0 text-muted">{notice.explanation}</p>
                  </div>
                ))}
              </section>
            ) : null}

            {scan.status === "complete" ? (
              <section aria-labelledby="findings-heading" className="grid gap-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 id="findings-heading" className="font-serif text-2xl font-semibold">
                    Findings ({visibleFindings.length})
                  </h2>
                  <div className="flex items-center gap-2">
                    <label className="text-sm font-medium" htmlFor="finding-filter">
                      Filter
                    </label>
                    <select
                      id="finding-filter"
                      className="field min-h-[38px] w-auto py-1 text-sm"
                      value={filter}
                      onChange={(event) => setFilter(event.target.value as "all" | Finding["status"])}
                    >
                      <option value="all">All</option>
                      <option value="needs_review">Needs review</option>
                      <option value="confirmed">Confirmed</option>
                      <option value="not_applicable">Not applicable</option>
                    </select>
                  </div>
                </div>

                {visibleFindings.length === 0 ? (
                  <div className="rounded-xl border border-border bg-surface p-6 text-sm text-muted">
                    {scan.findings.length === 0
                      ? "No heuristic findings matched in this archive."
                      : "No findings match the selected filter."}
                  </div>
                ) : (
                  <div className="grid gap-4">
                    {visibleFindings.map((finding) => (
                      <FindingCard
                        key={finding.id}
                        scanId={scan.id}
                        finding={finding}
                        onUpdated={() => {
                          queryClient.invalidateQueries({ queryKey: ["scan", scanId] });
                          queryClient.invalidateQueries({ queryKey: ["scans"] });
                        }}
                      />
                    ))}
                  </div>
                )}
              </section>
            ) : null}
          </>
        ) : null}
      </div>

      <ConfirmDeleteDialog
        open={confirmDeleteOpen}
        filename={scan?.filename || ""}
        isDeleting={deleteMutation.isPending}
        error={deleteError}
        onCancel={() => {
          setConfirmDeleteOpen(false);
          setDeleteError(null);
        }}
        onConfirm={() => deleteMutation.mutate()}
      />
    </AppShell>
  );
}
