import { Link, Navigate, Route, Routes } from "react-router-dom";
import { StyleguidePage } from "../styleguide/StyleguidePage";

export function App() {
  return (
    <Routes>
      <Route path="/styleguide" element={<StyleguidePage />} />
      <Route path="/" element={<HomePage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function HomePage() {
  return (
    <main className="min-h-screen bg-bg px-5 py-10 text-ink sm:px-8">
      <div className="mx-auto max-w-5xl">
        <p className="eyebrow">Local pilot · India-first</p>
        <h1 className="mt-5 max-w-3xl font-serif text-5xl leading-tight md:text-6xl">Know what to review in your app.</h1>
        <p className="mt-5 max-w-2xl text-lg text-muted">DPDP Fixer surfaces data-handling questions for your team to check. People review each finding and decide what to do.</p>
        <p className="mt-5 rounded-xl border border-border bg-surface p-4 text-sm"><strong>DPDP Fixer gives practical help, not legal advice.</strong> It does not certify compliance.</p>
        <div className="mt-8 flex flex-wrap gap-3">
          <a className="button button-primary" href="/styleguide">Explore the product styleguide</a>
          <span className="button button-secondary" aria-disabled="true">Free website check · coming later</span>
        </div>
        <footer className="mt-16 border-t border-border pt-5 text-sm text-muted">
          <Link className="focus-ring underline" to="/styleguide">Design system</Link>
        </footer>
      </div>
    </main>
  );
}
