import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ConfirmDisconnectDialog } from "../components/ConfirmDisconnectDialog";
import {
  connectGitHubInstallation,
  connectRepository,
  disconnectGitHubInstallation,
  formatApiError,
  getGitHubConfig,
  getMe,
  listAvailableInstallations,
  listAvailableRepositories,
  listGitHubInstallations,
  listOrganisations,
  listRepositories,
  startGitHubOAuth,
  startRepositoryScan,
  type AvailableInstallation,
  type AvailableRepository,
  type GitHubInstallation,
} from "../lib/api";

const OAUTH_CONTEXT_KEY = "dpdp_github_oauth";

interface PendingOAuthContext {
  orgId: number;
  action: "list_installations" | "connect_installation" | "list_repos" | "connect_repo";
  installationId?: number;
  githubRepoId?: number;
}

interface GitHubLocationState {
  message?: string;
  availableInstallations?: AvailableInstallation[];
  availableRepos?: AvailableRepository[];
  installationId?: number;
}

function saveOAuthContext(ctx: PendingOAuthContext): void {
  window.sessionStorage.setItem(OAUTH_CONTEXT_KEY, JSON.stringify(ctx));
}

function readAndClearOAuthContext(): PendingOAuthContext | null {
  const raw = window.sessionStorage.getItem(OAUTH_CONTEXT_KEY);
  window.sessionStorage.removeItem(OAUTH_CONTEXT_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PendingOAuthContext>;
    if (typeof parsed.orgId !== "number" || !parsed.action) return null;
    if (!["list_installations", "connect_installation", "list_repos", "connect_repo"].includes(parsed.action)) {
      return null;
    }
    return parsed as PendingOAuthContext;
  } catch {
    return null;
  }
}

export function GitHubPage() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const routeState = (location.state as GitHubLocationState | null) || null;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusHeadingAfterDisconnect = useRef(false);

  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(routeState?.message ?? null);
  const [availableInstallations, setAvailableInstallations] = useState<AvailableInstallation[]>(
    routeState?.availableInstallations ?? [],
  );
  const [availableRepos, setAvailableRepos] = useState<AvailableRepository[]>(routeState?.availableRepos ?? []);
  const [availableInstallationId, setAvailableInstallationId] = useState<number | null>(
    routeState?.installationId ?? null,
  );
  const [branchByRepo, setBranchByRepo] = useState<Record<number, string>>({});
  const [pendingDisconnect, setPendingDisconnect] = useState<GitHubInstallation | null>(null);
  const [disconnectError, setDisconnectError] = useState<string | null>(null);

  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });
  const orgsQuery = useQuery({
    queryKey: ["organisations"],
    queryFn: listOrganisations,
    enabled: Boolean(meQuery.data),
  });
  const configQuery = useQuery({
    queryKey: ["github-config"],
    queryFn: getGitHubConfig,
    enabled: Boolean(meQuery.data),
  });

  const orgs = orgsQuery.data || [];
  const requestedOrgParam = searchParams.get("org");
  const requestedOrgId = requestedOrgParam && /^\d+$/.test(requestedOrgParam) ? Number(requestedOrgParam) : null;
  const activeOrgId =
    (requestedOrgId && orgs.some((org) => org.id === requestedOrgId) ? requestedOrgId : null) ??
    meQuery.data?.personal_org_id ??
    null;
  const activeOrg = orgs.find((org) => org.id === activeOrgId) || null;
  const isOwner = activeOrg?.role === "owner";

  useEffect(() => {
    if (!pendingDisconnect && focusHeadingAfterDisconnect.current) {
      focusHeadingAfterDisconnect.current = false;
      const timer = window.setTimeout(() => headingRef.current?.focus(), 0);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [pendingDisconnect]);

  const installationsQuery = useQuery({
    queryKey: ["github-installations", activeOrgId],
    queryFn: () => listGitHubInstallations(activeOrgId!),
    enabled: Boolean(meQuery.data) && activeOrgId !== null,
  });

  const reposQuery = useQuery({
    queryKey: ["repositories", activeOrgId],
    queryFn: () => listRepositories(activeOrgId!),
    enabled: Boolean(meQuery.data) && activeOrgId !== null,
  });

  const startOAuthMutation = useMutation({
    mutationFn: async (ctx: PendingOAuthContext) => {
      const result = await startGitHubOAuth(ctx.orgId);
      saveOAuthContext(ctx);
      return result;
    },
    onSuccess: (result) => {
      setError(null);
      window.location.assign(result.authorize_url);
    },
    onError: (err) => setError(formatApiError(err, "Could not start GitHub connection.")),
  });

  const disconnectMutation = useMutation({
    mutationFn: (installationRowId: number) => disconnectGitHubInstallation(activeOrgId!, installationRowId),
    onSuccess: () => {
      focusHeadingAfterDisconnect.current = true;
      setPendingDisconnect(null);
      setDisconnectError(null);
      setError(null);
      setStatusMessage("GitHub installation disconnected and queued scans cancelled.");
      setAvailableRepos([]);
      setAvailableInstallationId(null);
      queryClient.invalidateQueries({ queryKey: ["github-installations", activeOrgId] });
      queryClient.invalidateQueries({ queryKey: ["repositories", activeOrgId] });
      queryClient.invalidateQueries({ queryKey: ["scans", activeOrgId] });
    },
    onError: (err) => setDisconnectError(formatApiError(err, "Could not disconnect installation.")),
  });

  const scanMutation = useMutation({
    mutationFn: ({ repoId, branch }: { repoId: number; branch?: string }) => startRepositoryScan(repoId, branch),
    onSuccess: (created) => {
      setError(null);
      queryClient.setQueryData(["scan", created.id], created);
      queryClient.invalidateQueries({ queryKey: ["scans", activeOrgId] });
      navigate(`/scans/${created.id}`);
    },
    onError: (err) => setError(formatApiError(err, "Could not start repository scan.")),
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

  const installations = installationsQuery.data || [];
  const repositories = reposQuery.data || [];
  const installUrl = configQuery.data?.install_url || null;

  return (
    <AppShell user={meQuery.data}>
      <div className="grid gap-6">
        <section className="rounded-xl border border-border bg-surface p-5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <h1 ref={headingRef} tabIndex={-1} className="focus-ring font-serif text-3xl font-semibold">
                GitHub integration
              </h1>
              <p className="mt-2 max-w-reading text-sm text-muted">
                Install the read-only GitHub App on an account you administer, connect it here, choose repositories, and start a scan.
              </p>
            </div>
            {orgs.length > 0 ? (
              <div className="grid min-w-[210px] gap-1">
                <label className="field-label text-xs" htmlFor="github-org-select">
                  Organisation
                </label>
                <select
                  id="github-org-select"
                  className="field min-h-[40px] py-1 text-sm"
                  value={activeOrgId ?? ""}
                  onChange={(event) => {
                    const nextId = Number(event.target.value);
                    setSearchParams(nextId === meQuery.data.personal_org_id ? {} : { org: String(nextId) });
                    setError(null);
                    setStatusMessage(null);
                    setAvailableInstallations([]);
                    setAvailableRepos([]);
                    setAvailableInstallationId(null);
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

          {error ? (
            <div className="notice notice-warning mt-4 text-sm" role="alert">
              {error}
            </div>
          ) : null}

          {statusMessage ? (
            <div className="notice notice-info mt-4 text-sm" role="status">
              {statusMessage}
            </div>
          ) : null}

          {isOwner && activeOrgId !== null ? (
            <div className="mt-4 flex flex-wrap gap-3">
              {installUrl ? (
                <a
                  href={installUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="button button-secondary"
                >
                  Install GitHub App
                </a>
              ) : null}
              <button
                type="button"
                className="button button-primary"
                disabled={startOAuthMutation.isPending}
                onClick={() => startOAuthMutation.mutate({ orgId: activeOrgId, action: "list_installations" })}
              >
                {startOAuthMutation.isPending ? "Redirecting to GitHub…" : "Connect GitHub"}
              </button>
            </div>
          ) : activeOrg ? (
            <p className="notice notice-info mt-4 text-sm" role="status">
              Reviewer access: you can view connected repositories, but only organisation owners can manage GitHub connections or start scans.
            </p>
          ) : null}
        </section>

        {availableInstallations.length > 0 && isOwner && activeOrgId !== null ? (
          <section aria-labelledby="available-installations-heading" className="rounded-xl border border-border bg-surface p-5">
            <h2 id="available-installations-heading" className="font-serif text-xl font-semibold">
              Choose a GitHub installation
            </h2>
            <p className="mt-1 text-sm text-muted">
              Only installations you administer are shown. Because each authorization code is single-use, selecting Connect will ask GitHub to confirm access and re-verify admin status.
            </p>
            <div className="mt-3 grid gap-2">
              {availableInstallations.map((inst) => (
                <div
                  key={inst.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{inst.account_login}</span>
                    <span className="ml-2 text-xs text-muted">{inst.account_type}</span>
                    <span className="ml-2 text-xs text-muted">ID {inst.id}</span>
                  </div>
                  {inst.already_connected ? (
                    <span className="status-badge status-success">connected</span>
                  ) : (
                    <button
                      type="button"
                      className="button button-primary min-h-[34px] px-3 py-1 text-xs"
                      disabled={startOAuthMutation.isPending}
                      onClick={() =>
                        startOAuthMutation.mutate({
                          orgId: activeOrgId,
                          action: "connect_installation",
                          installationId: inst.id,
                        })
                      }
                    >
                      Connect
                    </button>
                  )}
                </div>
              ))}
            </div>
          </section>
        ) : null}

        <section aria-labelledby="installations-heading" className="rounded-xl border border-border bg-surface p-5">
          <h2 id="installations-heading" className="font-serif text-xl font-semibold">
            Connected installations
          </h2>
          {installations.length === 0 ? (
            <p className="mt-2 text-sm text-muted">No GitHub installations connected for this organisation.</p>
          ) : (
            <div className="mt-3 grid gap-2">
              {installations.map((inst) => (
                <div
                  key={inst.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{inst.account_login}</span>
                    <span className="ml-2 text-xs text-muted">ID {inst.installation_id}</span>
                    <span
                      className={`ml-2 status-badge ${inst.status === "active" ? "status-success" : "status-warning"}`}
                    >
                      {inst.status}
                    </span>
                  </div>
                  {isOwner && activeOrgId !== null ? (
                    <div className="flex flex-wrap gap-2">
                      {inst.status === "active" ? (
                        <button
                          type="button"
                          className="button button-secondary min-h-[34px] px-3 py-1 text-xs"
                          disabled={startOAuthMutation.isPending}
                          onClick={() =>
                            startOAuthMutation.mutate({
                              orgId: activeOrgId,
                              action: "list_repos",
                              installationId: inst.installation_id,
                            })
                          }
                        >
                          Browse repositories
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="button button-ghost min-h-[34px] px-3 py-1 text-xs text-danger"
                        onClick={() => {
                          setDisconnectError(null);
                          setPendingDisconnect(inst);
                        }}
                      >
                        Disconnect
                      </button>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </section>

        {availableRepos.length > 0 && availableInstallationId !== null && isOwner && activeOrgId !== null ? (
          <section aria-labelledby="available-repos-heading" className="rounded-xl border border-border bg-surface p-5">
            <h2 id="available-repos-heading" className="font-serif text-xl font-semibold">
              Choose a repository
            </h2>
            <p className="mt-1 text-sm text-muted">
              Select a repository from installation {availableInstallationId} to connect. GitHub will ask to confirm access once more to verify repository access with a fresh single-use code.
            </p>
            <div className="mt-3 grid gap-2">
              {availableRepos.map((repo) => (
                <div
                  key={repo.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <span className="break-all font-medium">{repo.full_name}</span>
                    <span className="ml-2 text-xs text-muted">branch: {repo.default_branch}</span>
                    <span className="ml-2 status-badge status-info">{repo.private ? "private" : "public"}</span>
                  </div>
                  {repo.already_connected ? (
                    <span className="status-badge status-success">connected</span>
                  ) : (
                    <button
                      type="button"
                      className="button button-primary min-h-[34px] px-3 py-1 text-xs"
                      disabled={startOAuthMutation.isPending}
                      onClick={() =>
                        startOAuthMutation.mutate({
                          orgId: activeOrgId,
                          action: "connect_repo",
                          installationId: availableInstallationId,
                          githubRepoId: repo.id,
                        })
                      }
                    >
                      Connect repository
                    </button>
                  )}
                </div>
              ))}
            </div>
          </section>
        ) : null}

        <section aria-labelledby="connected-repos-heading" className="rounded-xl border border-border bg-surface p-5">
          <h2 id="connected-repos-heading" className="font-serif text-xl font-semibold">
            Connected repositories
          </h2>
          {repositories.length === 0 ? (
            <p className="mt-2 text-sm text-muted">
              No repositories connected yet. Connect a GitHub installation and browse its repositories above.
            </p>
          ) : (
            <div className="mt-3 grid gap-3">
              {repositories.map((repo) => {
                const branchValue = branchByRepo[repo.id] ?? repo.default_branch;
                return (
                  <div
                    key={repo.id}
                    className="flex flex-col gap-3 rounded-lg border border-border p-3 text-sm sm:flex-row sm:items-end sm:justify-between"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="break-all font-medium">{repo.full_name}</p>
                      <p className="text-xs text-muted">Default branch: {repo.default_branch}</p>
                    </div>
                    {isOwner ? (
                      <div className="flex flex-wrap items-end gap-2">
                        <div className="grid gap-1">
                          <label className="field-label text-xs" htmlFor={`branch-${repo.id}`}>
                            Branch
                          </label>
                          <input
                            id={`branch-${repo.id}`}
                            className="field min-h-[36px] w-[160px] py-1 text-sm"
                            value={branchValue}
                            onChange={(event) =>
                              setBranchByRepo((prev) => ({ ...prev, [repo.id]: event.target.value }))
                            }
                          />
                        </div>
                        <button
                          type="button"
                          className="button button-primary min-h-[36px] px-3 py-1 text-sm"
                          disabled={scanMutation.isPending}
                          onClick={() => scanMutation.mutate({ repoId: repo.id, branch: branchValue })}
                        >
                          {scanMutation.isPending ? "Starting…" : "Start scan"}
                        </button>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <ConfirmDisconnectDialog
        open={Boolean(pendingDisconnect)}
        accountLogin={pendingDisconnect?.account_login || ""}
        isDisconnecting={disconnectMutation.isPending}
        error={disconnectError}
        onCancel={() => {
          setPendingDisconnect(null);
          setDisconnectError(null);
        }}
        onConfirm={() => {
          if (pendingDisconnect) {
            disconnectMutation.mutate(pendingDisconnect.id);
          }
        }}
      />
    </AppShell>
  );
}

export function GitHubCallbackPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const startedRef = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });

  useEffect(() => {
    if (meQuery.isLoading || !meQuery.data || startedRef.current) return;
    startedRef.current = true;

    const params = new URLSearchParams(window.location.search);
    const code = params.get("code") || "";
    const state = params.get("state") || "";
    // Remove OAuth parameters from the browser URL bar immediately.
    window.history.replaceState({}, "", "/github/callback");

    const ctx = readAndClearOAuthContext();
    if (!ctx) {
      setError("Missing GitHub connection context. Start again from the GitHub page.");
      return;
    }
    if (!code || !state) {
      setError("GitHub did not return an authorization code and state.");
      return;
    }

    const targetPath = `/github?org=${ctx.orgId}`;

    if (ctx.action === "list_installations") {
      listAvailableInstallations(ctx.orgId, code, state)
        .then((installations) => {
          if (installations.length === 0) {
            navigate(targetPath, {
              replace: true,
              state: {
                message:
                  "No GitHub App installations found where you are an admin. Install the app first, then click Connect GitHub.",
              },
            });
            return;
          }
          navigate(targetPath, {
            replace: true,
            state: { availableInstallations: installations },
          });
        })
        .catch((err) => setError(formatApiError(err, "Could not load your GitHub installations.")));
      return;
    }

    const parsedInstId = ctx.installationId ?? null;
    if (!parsedInstId || parsedInstId <= 0) {
      setError("Missing installation ID for this GitHub connection step. Start again from the GitHub page.");
      return;
    }

    if (ctx.action === "connect_installation") {
      connectGitHubInstallation(ctx.orgId, parsedInstId, code, state)
        .then(() => {
          queryClient.invalidateQueries({ queryKey: ["github-installations", ctx.orgId] });
          navigate(targetPath, { replace: true, state: { message: "GitHub installation connected." } });
        })
        .catch((err) => setError(formatApiError(err, "Could not connect GitHub installation.")));
      return;
    }

    if (ctx.action === "list_repos") {
      listAvailableRepositories(ctx.orgId, parsedInstId, code, state)
        .then((repos) => {
          navigate(targetPath, {
            replace: true,
            state: { availableRepos: repos, installationId: parsedInstId },
          });
        })
        .catch((err) => setError(formatApiError(err, "Could not load available repositories.")));
      return;
    }

    if (ctx.action === "connect_repo") {
      if (!ctx.githubRepoId) {
        setError("Missing repository ID for GitHub connection.");
        return;
      }
      connectRepository(ctx.orgId, parsedInstId, ctx.githubRepoId, code, state)
        .then(() => {
          queryClient.invalidateQueries({ queryKey: ["repositories", ctx.orgId] });
          navigate(targetPath, { replace: true, state: { message: "Repository connected." } });
        })
        .catch((err) => setError(formatApiError(err, "Could not connect repository.")));
    }
  }, [meQuery.isLoading, meQuery.data, navigate, queryClient]);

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
      <section className="rounded-xl border border-border bg-surface p-5">
        <h1 className="font-serif text-3xl font-semibold">Completing GitHub connection</h1>
        {error ? (
          <div className="mt-4 grid gap-3">
            <div className="notice notice-warning text-sm" role="alert">
              {error}
            </div>
            <div>
              <Link className="button button-secondary" to="/github">
                Back to GitHub settings
              </Link>
            </div>
          </div>
        ) : (
          <p className="mt-2 text-sm text-muted" role="status">
            Verifying your GitHub authorization…
          </p>
        )}
      </section>
    </AppShell>
  );
}
