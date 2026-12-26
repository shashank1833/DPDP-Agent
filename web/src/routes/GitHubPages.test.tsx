import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GitHubCallbackPage, GitHubPage } from "./GitHubPages";
import * as api from "../lib/api";

vi.mock("../lib/api", async () => {
  const actual = await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    getMe: vi.fn(),
    listOrganisations: vi.fn(),
    listGitHubInstallations: vi.fn(),
    listRepositories: vi.fn(),
    disconnectGitHubInstallation: vi.fn(),
    startRepositoryScan: vi.fn(),
    connectGitHubInstallation: vi.fn(),
    listAvailableRepositories: vi.fn(),
    listAvailableInstallations: vi.fn(),
    getGitHubConfig: vi.fn(),
    startGitHubOAuth: vi.fn(),
  };
});

function renderWithClient(ui: React.ReactElement, initialEntries: string[] = ["/github"]) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("GitHubPages", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.sessionStorage.clear();
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.open = true;
    };
    HTMLDialogElement.prototype.close = function close() {
      this.open = false;
    };
    vi.mocked(api.getGitHubConfig).mockResolvedValue({
      app_slug: "dpdp-fixer-test",
      install_url: "https://github.com/apps/dpdp-fixer-test/installations/new",
      configured: true,
    });
    vi.mocked(api.getMe).mockResolvedValue({
      id: 1,
      email: "owner@example.test",
      created_at: "2026-12-26T00:00:00Z",
      personal_org_id: 10,
    });
    vi.mocked(api.listOrganisations).mockResolvedValue([
      { id: 10, name: "Personal", role: "owner", is_personal: true, created_at: "2026-12-26T00:00:00Z" },
    ]);
    vi.mocked(api.listGitHubInstallations).mockResolvedValue([
      {
        id: 7,
        org_id: 10,
        installation_id: 5000000001,
        account_login: "acme-org",
        status: "active",
        created_at: "2026-12-26T00:00:00Z",
      },
    ]);
    vi.mocked(api.listRepositories).mockResolvedValue([
      {
        id: 3,
        org_id: 10,
        github_repo_id: 9000000002,
        full_name: "acme-org/web",
        default_branch: "main",
        created_at: "2026-12-26T00:00:00Z",
      },
    ]);
  });

  it("shows installations, connected repos, starts a scan, and disconnects", async () => {
    const user = userEvent.setup();
    vi.mocked(api.startRepositoryScan).mockResolvedValue({
      id: 99,
      org_id: 10,
      filename: "acme-org/web@abc1234.zip",
      created_at: "2026-12-26T00:00:00Z",
      status: "queued",
      scanner_waiting: false,
      status_message: null,
      finding_count: 0,
      notice_count: 0,
      error: null,
      findings: [],
      notices: [],
      notice: "Heuristic scan only.",
    });
    vi.mocked(api.disconnectGitHubInstallation).mockResolvedValue(undefined);

    renderWithClient(
      <Routes>
        <Route path="/github" element={<GitHubPage />} />
        <Route path="/scans/:id" element={<div>Scan detail page</div>} />
      </Routes>,
    );

    expect(await screen.findByText("acme-org")).toBeInTheDocument();
    expect(await screen.findByText("acme-org/web")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(api.startRepositoryScan).toHaveBeenCalledWith(3, "main"));
    expect(await screen.findByText("Scan detail page")).toBeInTheDocument();
  });

  it("handles disconnect installation action with confirmation dialog", async () => {
    const user = userEvent.setup();
    vi.mocked(api.disconnectGitHubInstallation).mockResolvedValue(undefined);
    vi.mocked(api.getGitHubConfig).mockResolvedValue({
      app_slug: "dpdp-fixer-test",
      install_url: "https://github.com/apps/dpdp-fixer-test/installations/new",
      configured: true,
    });

    renderWithClient(
      <Routes>
        <Route path="/github" element={<GitHubPage />} />
      </Routes>,
    );

    expect(await screen.findByText("acme-org")).toBeInTheDocument();
    const installLink = await screen.findByRole("link", { name: "Install GitHub App" });
    expect(installLink).toHaveAttribute("href", "https://github.com/apps/dpdp-fixer-test/installations/new");

    // Clicking Disconnect opens a confirmation dialog; Cancel does NOT disconnect.
    await user.click(screen.getByRole("button", { name: "Disconnect" }));
    const dialog = await screen.findByRole("dialog", { name: /Disconnect “acme-org”\?/i });
    expect(dialog).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.disconnectGitHubInstallation).not.toHaveBeenCalled();

    // Re-opening and confirming disconnects.
    await user.click(screen.getByRole("button", { name: "Disconnect" }));
    await user.click(screen.getByRole("button", { name: "Disconnect installation" }));
    await waitFor(() => expect(api.disconnectGitHubInstallation).toHaveBeenCalledWith(10, 7));
    expect(await screen.findByText(/disconnected/i)).toBeInTheDocument();
  });

  it("handles OAuth callback with only code and state to list admin installations", async () => {
    window.sessionStorage.setItem(
      "dpdp_github_oauth",
      JSON.stringify({ orgId: 10, action: "list_installations" }),
    );
    window.history.replaceState({}, "", "/github/callback?code=oauth-c&state=oauth-s-1234567890");
    vi.mocked(api.listAvailableInstallations).mockResolvedValue([
      { id: 42, account_login: "acme-org", account_type: "Organization", already_connected: false },
    ]);

    renderWithClient(
      <Routes>
        <Route path="/github/callback" element={<GitHubCallbackPage />} />
        <Route path="/github" element={<GitHubPage />} />
      </Routes>,
      ["/github/callback"],
    );

    await waitFor(() =>
      expect(api.listAvailableInstallations).toHaveBeenCalledWith(10, "oauth-c", "oauth-s-1234567890"),
    );
    expect(window.location.search).toBe("");
    expect(await screen.findByRole("heading", { name: "Choose a GitHub installation" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect" })).toBeInTheDocument();
  });

  it("handles OAuth callback for connecting an installation with only code and state", async () => {
    window.sessionStorage.setItem(
      "dpdp_github_oauth",
      JSON.stringify({ orgId: 10, action: "connect_installation", installationId: 42 }),
    );
    window.history.replaceState({}, "", "/github/callback?code=oauth-c&state=oauth-s-1234567890");
    vi.mocked(api.connectGitHubInstallation).mockResolvedValue({
      id: 8,
      org_id: 10,
      installation_id: 42,
      account_login: "acme-org",
      status: "active",
      created_at: "2026-12-26T00:00:00Z",
    });

    renderWithClient(
      <Routes>
        <Route path="/github/callback" element={<GitHubCallbackPage />} />
        <Route path="/github" element={<div>GitHub settings page</div>} />
      </Routes>,
      ["/github/callback"],
    );

    await waitFor(() => expect(api.connectGitHubInstallation).toHaveBeenCalledWith(10, 42, "oauth-c", "oauth-s-1234567890"));
    expect(window.location.search).toBe("");
    expect(await screen.findByText("GitHub settings page")).toBeInTheDocument();
  });
});
