import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { logoutAccount, type User } from "../lib/api";

interface AppShellProps {
  user?: User | null;
  children: ReactNode;
}

export function AppShell({ user, children }: AppShellProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const logoutMutation = useMutation({
    mutationFn: logoutAccount,
    onSettled: () => {
      queryClient.setQueryData(["me"], null);
      queryClient.removeQueries({ queryKey: ["scans"] });
      queryClient.removeQueries({ queryKey: ["scan"] });
      navigate("/login");
    },
  });

  return (
    <div className="min-h-screen bg-bg text-ink">
      <a className="skip-link focus-ring" href="#main-content">
        Skip to main content
      </a>
      <header className="border-b border-border bg-surface">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <Link className="focus-ring font-serif text-xl font-semibold text-ink no-underline" to={user ? "/scans" : "/"}>
            DPDP Fixer
          </Link>
          <nav aria-label="Primary" className="flex flex-wrap items-center gap-3 text-sm">
            {user ? (
              <>
                <Link className="focus-ring font-medium text-ink underline-offset-4 hover:underline" to="/scans">
                  Scans
                </Link>
                <Link className="focus-ring font-medium text-ink underline-offset-4 hover:underline" to="/orgs">
                  Organisations
                </Link>
                <Link className="focus-ring font-medium text-ink underline-offset-4 hover:underline" to="/github">
                  GitHub
                </Link>
                <span className="max-w-[180px] truncate text-muted" title={user.email}>
                  {user.email}
                </span>
                <button
                  type="button"
                  className="button button-secondary focus-ring min-h-[38px] px-3 py-1 text-sm"
                  onClick={() => logoutMutation.mutate()}
                  disabled={logoutMutation.isPending}
                >
                  {logoutMutation.isPending ? "Signing out…" : "Sign out"}
                </button>
              </>
            ) : (
              <>
                <Link className="focus-ring font-medium text-ink underline-offset-4 hover:underline" to="/login">
                  Sign in
                </Link>
                <Link className="button button-primary focus-ring min-h-[38px] px-3 py-1 text-sm" to="/register">
                  Create account
                </Link>
              </>
            )}
          </nav>
        </div>
      </header>
      <main id="main-content" className="mx-auto max-w-5xl px-4 py-6 sm:px-6 sm:py-8">
        <p className="legal-banner mb-6 text-sm" role="note">
          <strong>DPDP Fixer gives practical help, not legal advice.</strong> It does not certify compliance.
        </p>
        {children}
      </main>
      <footer className="mx-auto max-w-5xl border-t border-border px-4 py-5 text-sm text-muted sm:px-6">
        <Link className="focus-ring underline" to="/styleguide">
          Design system
        </Link>
      </footer>
    </div>
  );
}
