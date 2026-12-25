import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import {
  addMember,
  createOrganisation,
  formatApiError,
  getMe,
  listAuditLog,
  listMembers,
  listOrganisations,
  removeMember,
} from "../lib/api";

export function OrgsPage() {
  const queryClient = useQueryClient();
  const [selectedOrgId, setSelectedOrgId] = useState<number | null>(null);
  const [newOrgName, setNewOrgName] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberRole, setMemberRole] = useState<"owner" | "reviewer">("reviewer");
  const [auditCursor, setAuditCursor] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });
  const orgsQuery = useQuery({
    queryKey: ["organisations"],
    queryFn: listOrganisations,
    enabled: Boolean(meQuery.data),
  });

  const orgs = orgsQuery.data || [];
  const activeOrgId = selectedOrgId ?? meQuery.data?.personal_org_id ?? null;
  const activeOrg = orgs.find((org) => org.id === activeOrgId) || null;
  const isOwner = activeOrg?.role === "owner";

  const membersQuery = useQuery({
    queryKey: ["members", activeOrgId],
    queryFn: () => listMembers(activeOrgId!),
    enabled: Boolean(meQuery.data) && activeOrgId !== null,
  });

  const auditQuery = useQuery({
    queryKey: ["audit-log", activeOrgId, auditCursor],
    queryFn: () => listAuditLog(activeOrgId!, 20, auditCursor),
    enabled: Boolean(meQuery.data) && activeOrgId !== null && isOwner,
  });

  const createOrgMutation = useMutation({
    mutationFn: () => createOrganisation(newOrgName.trim()),
    onSuccess: (created) => {
      setNewOrgName("");
      setError(null);
      setSelectedOrgId(created.id);
      queryClient.invalidateQueries({ queryKey: ["organisations"] });
    },
    onError: (err) => setError(formatApiError(err, "Could not create organisation.")),
  });

  const addMemberMutation = useMutation({
    mutationFn: () => addMember(activeOrgId!, memberEmail.trim(), memberRole),
    onSuccess: () => {
      setMemberEmail("");
      setError(null);
      queryClient.invalidateQueries({ queryKey: ["members", activeOrgId] });
    },
    onError: (err) => setError(formatApiError(err, "Could not add member.")),
  });

  const removeMemberMutation = useMutation({
    mutationFn: (memberUserId: number) => removeMember(activeOrgId!, memberUserId),
    onSuccess: () => {
      setError(null);
      queryClient.invalidateQueries({ queryKey: ["members", activeOrgId] });
      queryClient.invalidateQueries({ queryKey: ["organisations"] });
    },
    onError: (err) => setError(formatApiError(err, "Could not remove member.")),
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

  return (
    <AppShell user={meQuery.data}>
      <div className="grid gap-6">
        <section className="rounded-xl border border-border bg-surface p-5">
          <h1 className="font-serif text-3xl font-semibold">Organisations</h1>
          <p className="mt-2 max-w-reading text-sm text-muted">
            Create shared organisations and invite existing accounts as owners or reviewers.
          </p>

          {error ? (
            <div className="notice notice-warning mt-4 text-sm" role="alert">
              {error}
            </div>
          ) : null}

          <form
            className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
            onSubmit={(event) => {
              event.preventDefault();
              if (newOrgName.trim().length < 2) {
                setError("Organisation name must be at least 2 characters.");
                return;
              }
              createOrgMutation.mutate();
            }}
          >
            <div className="grid flex-1 gap-1">
              <label className="field-label text-sm" htmlFor="new-org-name">
                New organisation name
              </label>
              <input
                id="new-org-name"
                className="field"
                value={newOrgName}
                onChange={(event) => setNewOrgName(event.target.value)}
                placeholder="Acme Privacy Team"
              />
            </div>
            <button type="submit" className="button button-primary shrink-0" disabled={createOrgMutation.isPending}>
              {createOrgMutation.isPending ? "Creating…" : "Create organisation"}
            </button>
          </form>
        </section>

        <section className="rounded-xl border border-border bg-surface p-5">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="grid min-w-[220px] gap-1">
              <label className="field-label text-xs" htmlFor="manage-org-select">
                Selected organisation
              </label>
              <select
                id="manage-org-select"
                className="field min-h-[40px] py-1 text-sm"
                value={activeOrgId ?? ""}
                onChange={(event) => {
                  setSelectedOrgId(Number(event.target.value));
                  setAuditCursor(null);
                }}
              >
                {orgs.map((org) => (
                  <option key={org.id} value={org.id}>
                    {org.is_personal ? `${org.name} (personal)` : org.name} — {org.role}
                  </option>
                ))}
              </select>
            </div>
            {activeOrg ? (
              <Link
                className="button button-secondary min-h-[38px] px-3 py-1 text-sm"
                to={activeOrg.id === meQuery.data.personal_org_id ? "/scans" : `/scans?org=${activeOrg.id}`}
              >
                View scans
              </Link>
            ) : null}
          </div>

          {isOwner ? (
            <form
              className="mt-5 grid gap-3 border-t border-border pt-4 sm:grid-cols-[1fr_140px_auto] sm:items-end"
              onSubmit={(event) => {
                event.preventDefault();
                if (!memberEmail.trim()) {
                  setError("Enter the member's email address.");
                  return;
                }
                addMemberMutation.mutate();
              }}
            >
              <div className="grid gap-1">
                <label className="field-label text-xs" htmlFor="member-email">
                  Member email
                </label>
                <input
                  id="member-email"
                  type="email"
                  className="field"
                  value={memberEmail}
                  onChange={(event) => setMemberEmail(event.target.value)}
                  placeholder="reviewer@example.test"
                />
              </div>
              <div className="grid gap-1">
                <label className="field-label text-xs" htmlFor="member-role">
                  Role
                </label>
                <select
                  id="member-role"
                  className="field"
                  value={memberRole}
                  onChange={(event) => setMemberRole(event.target.value as "owner" | "reviewer")}
                >
                  <option value="reviewer">Reviewer</option>
                  <option value="owner">Owner</option>
                </select>
              </div>
              <button type="submit" className="button button-primary shrink-0" disabled={addMemberMutation.isPending}>
                {addMemberMutation.isPending ? "Adding…" : "Add member"}
              </button>
            </form>
          ) : null}

          <h2 className="mt-5 font-serif text-xl font-semibold">Members</h2>
          <div className="mt-3 grid gap-2">
            {(membersQuery.data || []).map((member) => (
              <div
                key={member.user_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-sm"
              >
                <div className="min-w-0 flex-1">
                  <span className="break-all font-medium">{member.email}</span>
                  <span className="ml-2 status-badge status-info">{member.role}</span>
                </div>
                {isOwner && !member.is_personal_owner ? (
                  <button
                    type="button"
                    className="button button-ghost min-h-[34px] px-3 py-1 text-xs text-danger"
                    onClick={() => removeMemberMutation.mutate(member.user_id)}
                    disabled={removeMemberMutation.isPending}
                  >
                    Remove
                  </button>
                ) : member.is_personal_owner ? (
                  <span className="text-xs text-muted">Original owner</span>
                ) : null}
              </div>
            ))}
          </div>
        </section>

        {isOwner ? (
          <section aria-labelledby="audit-heading" className="rounded-xl border border-border bg-surface p-5">
            <h2 id="audit-heading" className="font-serif text-xl font-semibold">
              Audit log
            </h2>
            <p className="mt-1 text-sm text-muted">
              Append-only activity history. Passwords, tokens, filenames, file contents, findings text, and review notes are never recorded.
            </p>
            <div className="mt-3 grid gap-2">
              {(auditQuery.data?.items || []).map((entry) => (
                <div key={entry.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-sm">
                  <div className="min-w-0 flex-1">
                    <code className="font-medium">{entry.action}</code>
                    {entry.target_type && entry.target_id !== null ? (
                      <span className="ml-2 text-xs text-muted">
                        {entry.target_type} #{entry.target_id}
                      </span>
                    ) : null}
                  </div>
                  <span className="text-xs text-muted">{new Date(entry.created_at).toLocaleString()}</span>
                </div>
              ))}
              {auditQuery.isSuccess && auditQuery.data.items.length === 0 ? (
                <p className="text-sm text-muted">No audit entries yet.</p>
              ) : null}
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              {auditCursor !== null ? (
                <button
                  type="button"
                  className="button button-secondary min-h-[36px] px-3 py-1 text-xs"
                  onClick={() => setAuditCursor(null)}
                >
                  Newest
                </button>
              ) : null}
              {auditQuery.data?.has_more && auditQuery.data.next_cursor !== null ? (
                <button
                  type="button"
                  className="button button-secondary min-h-[36px] px-3 py-1 text-xs"
                  onClick={() => setAuditCursor(auditQuery.data.next_cursor)}
                >
                  Older entries
                </button>
              ) : null}
            </div>
          </section>
        ) : null}
      </div>
    </AppShell>
  );
}
