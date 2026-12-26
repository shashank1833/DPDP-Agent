import { useQuery } from "@tanstack/react-query";
import { Link, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { getMe } from "../lib/api";
import { StyleguidePage } from "../styleguide/StyleguidePage";
import { LoginPage, RegisterPage } from "./AuthPages";
import { GitHubCallbackPage, GitHubPage } from "./GitHubPages";
import { OrgsPage } from "./OrgsPage";
import { ScanDetailPage } from "./ScanDetailPage";
import { ScansPage } from "./ScansPage";

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/orgs" element={<OrgsPage />} />
      <Route path="/github" element={<GitHubPage />} />
      <Route path="/github/callback" element={<GitHubCallbackPage />} />
      <Route path="/scans" element={<ScansPage />} />
      <Route path="/scans/:id" element={<ScanDetailPage />} />
      <Route path="/styleguide" element={<StyleguidePage />} />
      <Route path="/" element={<HomePage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function HomePage() {
  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });

  return (
    <AppShell user={meQuery.data}>
      <section className="max-w-3xl py-4">
        <p className="eyebrow">Local pilot · India-first</p>
        <h1 className="mt-4 font-serif text-4xl leading-tight sm:text-5xl md:text-6xl">
          Know what to review in your app.
        </h1>
        <p className="mt-5 max-w-2xl text-lg text-muted">
          DPDP Fixer surfaces data-handling questions for your team to check. People review each finding and decide
          what to do.
        </p>
        <div className="mt-8 flex flex-wrap gap-3">
          {meQuery.data ? (
            <Link className="button button-primary" to="/scans">
              Open your scans
            </Link>
          ) : (
            <>
              <Link className="button button-primary" to="/register">
                Create account
              </Link>
              <Link className="button button-secondary" to="/login">
                Sign in
              </Link>
            </>
          )}
          <Link className="button button-ghost" to="/styleguide">
            Design system
          </Link>
        </div>
      </section>
    </AppShell>
  );
}
