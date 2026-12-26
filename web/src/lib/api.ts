export interface User {
  id: number;
  email: string;
  created_at: string;
  personal_org_id: number | null;
}

export interface Organisation {
  id: number;
  name: string;
  role: "owner" | "reviewer";
  is_personal: boolean;
  created_at: string;
}

export interface AuditEntry {
  id: number;
  org_id: number | null;
  actor_user_id: number | null;
  action: string;
  target_type: string | null;
  target_id: number | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogPage {
  items: AuditEntry[];
  next_cursor: number | null;
  has_more: boolean;
}

export interface Member {
  user_id: number;
  email: string;
  role: "owner" | "reviewer";
  is_personal_owner: boolean;
  created_at: string;
}

export interface ScanSummary {
  id: number;
  org_id: number;
  filename: string;
  created_at: string;
  status: string;
  scanner_waiting: boolean;
  status_message: string | null;
  finding_count: number;
  notice_count: number;
}

export interface Finding {
  id: string;
  rule: string;
  title: string;
  severity: "low" | "medium" | "high";
  file: string;
  line: number;
  explanation: string;
  status: "needs_review" | "confirmed" | "not_applicable";
  review_note?: string;
}

export interface ScanNotice {
  id: string;
  rule: string;
  title: string;
  severity: "low" | "medium" | "high";
  file: string;
  line: number;
  explanation: string;
  status: string;
}

export interface ScanDetail extends ScanSummary {
  error: string | null;
  findings: Finding[];
  notices: ScanNotice[];
  notice: string;
}

export interface GitHubInstallation {
  id: number;
  org_id: number;
  installation_id: number;
  account_login: string;
  status: string;
  created_at: string;
}

export interface ConnectedRepository {
  id: number;
  org_id: number;
  github_repo_id: number;
  full_name: string;
  default_branch: string;
  created_at: string;
}

export interface AvailableRepository {
  id: number;
  full_name: string;
  default_branch: string;
  private: boolean;
  already_connected: boolean;
}

export interface GitHubAppConfig {
  app_slug: string | null;
  install_url: string | null;
  configured: boolean;
}

export interface AvailableInstallation {
  id: number;
  account_login: string;
  account_type: string;
  already_connected: boolean;
}

export class ApiError extends Error {
  status: number;
  retryAfter: number | null;

  constructor(status: number, message: string, retryAfter: number | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export function getCsrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)dpdp_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }
  const response = await fetch(path, {
    ...init,
    credentials: "include",
    headers,
  });

  if (response.status === 204) {
    return undefined as T;
  }

  let body: unknown = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      body = await response.json();
    } catch {
      body = null;
    }
  }

  if (!response.ok) {
    const detail =
      body && typeof body === "object" && "detail" in body && typeof body.detail === "string"
        ? body.detail
        : `Request failed (${response.status}).`;
    const retryHeader = response.headers.get("retry-after");
    const retryAfter = retryHeader && /^\d+$/.test(retryHeader) ? Number(retryHeader) : null;
    throw new ApiError(response.status, detail, retryAfter);
  }

  return body as T;
}

export function getMe(): Promise<User> {
  return apiFetch<User>("/api/auth/me");
}

export function registerAccount(email: string, password: string): Promise<{ user: User }> {
  return apiFetch<{ user: User }>("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

export function loginAccount(email: string, password: string): Promise<{ user: User }> {
  return apiFetch<{ user: User }>("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

export function logoutAccount(): Promise<{ status: string }> {
  return apiFetch<{ status: string }>("/api/auth/logout", { method: "POST" });
}

export function listOrganisations(): Promise<Organisation[]> {
  return apiFetch<Organisation[]>("/api/organisations");
}

export function createOrganisation(name: string): Promise<Organisation> {
  return apiFetch<Organisation>("/api/organisations", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
}

export function listMembers(orgId: number): Promise<Member[]> {
  return apiFetch<Member[]>(`/api/organisations/${orgId}/members`);
}

export function addMember(orgId: number, email: string, role: "owner" | "reviewer"): Promise<Member> {
  return apiFetch<Member>(`/api/organisations/${orgId}/members`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, role }),
  });
}

export function removeMember(orgId: number, memberUserId: number): Promise<void> {
  return apiFetch<void>(`/api/organisations/${orgId}/members/${memberUserId}`, {
    method: "DELETE",
  });
}

export function listAuditLog(orgId: number, limit = 20, cursor?: number | null): Promise<AuditLogPage> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (typeof cursor === "number") {
    params.set("cursor", String(cursor));
  }
  return apiFetch<AuditLogPage>(`/api/organisations/${orgId}/audit-log?${params.toString()}`);
}

export async function downloadScanReport(scanId: number): Promise<Blob> {
  const headers = new Headers();
  const csrf = getCsrfToken();
  if (csrf) {
    headers.set("X-CSRF-Token", csrf);
  }
  const response = await fetch(`/api/scans/${scanId}/report`, {
    method: "POST",
    credentials: "include",
    headers,
  });
  if (!response.ok) {
    let detail = `Request failed (${response.status}).`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      // keep fallback message
    }
    throw new ApiError(response.status, detail);
  }
  return response.blob();
}

export function listScans(orgId?: number): Promise<ScanSummary[]> {
  const query = typeof orgId === "number" ? `?org_id=${orgId}` : "";
  return apiFetch<ScanSummary[]>(`/api/scans${query}`);
}

export function getScan(scanId: number): Promise<ScanDetail> {
  return apiFetch<ScanDetail>(`/api/scans/${scanId}`);
}

export function uploadScanZip(file: File, orgId?: number): Promise<ScanDetail> {
  const form = new FormData();
  form.append("file", file);
  if (typeof orgId === "number") {
    form.append("org_id", String(orgId));
  }
  return apiFetch<ScanDetail>("/api/scans", {
    method: "POST",
    body: form,
  });
}

export function deleteScan(scanId: number): Promise<void> {
  return apiFetch<void>(`/api/scans/${scanId}`, { method: "DELETE" });
}

export function reviewFinding(
  scanId: number,
  findingId: string,
  status: Finding["status"],
  note: string,
): Promise<ScanDetail> {
  return apiFetch<ScanDetail>(`/api/scans/${scanId}/findings`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ finding_id: findingId, status, note }),
  });
}

export function getGitHubConfig(): Promise<GitHubAppConfig> {
  return apiFetch<GitHubAppConfig>("/api/github/config");
}

export function listAvailableInstallations(
  orgId: number,
  code: string,
  state: string,
): Promise<AvailableInstallation[]> {
  return apiFetch<AvailableInstallation[]>(`/api/organisations/${orgId}/github/available-installations`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, state }),
  });
}

export function startGitHubOAuth(orgId: number): Promise<{ state: string; authorize_url: string }> {
  return apiFetch<{ state: string; authorize_url: string }>(`/api/organisations/${orgId}/github/oauth/start`, {
    method: "POST",
  });
}

export function listGitHubInstallations(orgId: number): Promise<GitHubInstallation[]> {
  return apiFetch<GitHubInstallation[]>(`/api/organisations/${orgId}/github/installations`);
}

export function connectGitHubInstallation(
  orgId: number,
  installationId: number,
  code: string,
  state: string,
): Promise<GitHubInstallation> {
  return apiFetch<GitHubInstallation>(`/api/organisations/${orgId}/github/installations`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ installation_id: installationId, code, state }),
  });
}

export function disconnectGitHubInstallation(orgId: number, installationRowId: number): Promise<void> {
  return apiFetch<void>(`/api/organisations/${orgId}/github/installations/${installationRowId}`, {
    method: "DELETE",
  });
}

export function listAvailableRepositories(
  orgId: number,
  installationId: number,
  code: string,
  state: string,
): Promise<AvailableRepository[]> {
  return apiFetch<AvailableRepository[]>(`/api/organisations/${orgId}/github/available-repositories`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ installation_id: installationId, code, state }),
  });
}

export function listRepositories(orgId: number): Promise<ConnectedRepository[]> {
  return apiFetch<ConnectedRepository[]>(`/api/organisations/${orgId}/repositories`);
}

export function connectRepository(
  orgId: number,
  installationId: number,
  githubRepoId: number,
  code: string,
  state: string,
): Promise<ConnectedRepository> {
  return apiFetch<ConnectedRepository>(`/api/organisations/${orgId}/repositories`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      installation_id: installationId,
      github_repo_id: githubRepoId,
      code,
      state,
    }),
  });
}

export function startRepositoryScan(repoId: number, branch?: string): Promise<ScanDetail> {
  const payload = branch && branch.trim() ? { branch: branch.trim() } : {};
  return apiFetch<ScanDetail>(`/api/repositories/${repoId}/scans`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function formatApiError(error: unknown, fallback = "Something went wrong. Please try again."): string {
  if (error instanceof ApiError) {
    if (error.status === 429 && error.retryAfter) {
      return `${error.message} Try again in ${error.retryAfter} seconds.`;
    }
    return error.message;
  }
  return fallback;
}
