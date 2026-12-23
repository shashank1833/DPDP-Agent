import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "./components/Button";
import { StatusBadge } from "./components/StatusBadge";

type Theme = "light" | "dark";

export function StyleguidePage() {
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = localStorage.getItem("dpdp-theme");
    if (stored === "dark" || stored === "light") return stored;
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("dpdp-theme", theme);
  }, [theme]);

  return (
    <div className="min-h-screen bg-bg text-ink">
      <a className="skip-link" href="#main">Skip to content</a>
      <header className="border-b border-border bg-surface">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <Link className="focus-ring rounded font-semibold" to="/">DPDP Fixer <span className="text-muted">/ Styleguide</span></Link>
          <button className="button button-secondary" type="button" aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`} onClick={() => setTheme(theme === "light" ? "dark" : "light")}>
            {theme === "light" ? "Use dark theme" : "Use light theme"}
          </button>
        </div>
      </header>
      <main id="main" className="mx-auto max-w-6xl px-4 py-9 sm:px-6">
        <p className="eyebrow">UI foundation · {theme} theme</p>
        <h1 className="mt-3 font-serif text-4xl sm:text-5xl">Component styleguide</h1>
        <p className="mt-3 max-w-reading text-muted">Calm, legible components for a careful privacy workflow. Status always uses words as well as colour.</p>
        <p className="legal-banner mt-6" role="note">DPDP Fixer gives practical help, not legal advice.</p>

        <section className="style-section" aria-labelledby="buttons-title">
          <h2 id="buttons-title">Buttons and focus</h2>
          <p className="section-intro">Primary actions are clear; destructive actions stay visually distinct.</p>
          <div className="flex flex-wrap gap-3">
            <Button>Start a scan</Button><Button variant="secondary">View report</Button><Button variant="ghost">Cancel</Button><Button variant="danger">Delete scan</Button><Button disabled>Working…</Button>
          </div>
        </section>

        <section className="style-section" aria-labelledby="fields-title">
          <h2 id="fields-title">Form controls</h2>
          <form className="grid max-w-2xl gap-4 sm:grid-cols-2" onSubmit={(event) => event.preventDefault()}>
            <label className="field-label">Organisation name<input className="field" placeholder="Example Labs" /></label>
            <label className="field-label">Review status<select className="field" defaultValue="needs-review"><option value="needs-review">Needs review</option><option value="confirmed">Confirmed</option><option value="not-applicable">Not applicable</option></select></label>
            <label className="field-label sm:col-span-2">Reviewer note<textarea className="field min-h-24" placeholder="What did you verify?" /></label>
            <label className="inline-flex min-h-11 items-center gap-3 text-sm"><input className="size-5 accent-primary" type="checkbox" /> I reviewed this finding</label>
          </form>
        </section>

        <section className="style-section" aria-labelledby="statuses-title">
          <h2 id="statuses-title">Status and feedback</h2>
          <div className="flex flex-wrap gap-2"><StatusBadge tone="success">Confirmed</StatusBadge><StatusBadge tone="warning">Needs review</StatusBadge><StatusBadge tone="danger">Blocked</StatusBadge><StatusBadge tone="info">In progress</StatusBadge></div>
          <div className="notice notice-warning mt-4" role="status"><strong>Review needed.</strong> Confirm the data flow before drafting a fix.</div>
          <div className="notice notice-info mt-3" role="status"><strong>Scan queued.</strong> We’ll show findings when it finishes.</div>
        </section>

        <section className="style-section" aria-labelledby="cards-title">
          <h2 id="cards-title">Finding card</h2>
          <article className="finding-card">
            <div className="flex flex-wrap items-start justify-between gap-3"><div><p className="eyebrow">Potential data flow · line 42</p><h3 className="mt-2 text-xl font-semibold">Camera frame sent to monitoring endpoint</h3></div><StatusBadge tone="warning">Needs review</StatusBadge></div>
            <p className="mt-3 max-w-reading text-muted">Trace whether the frame leaves the device, who can access it, and how long it is retained. This finding is a review prompt, not a legal conclusion.</p>
            <div className="mt-5 flex flex-wrap gap-2"><Button variant="secondary">Confirm finding</Button><Button variant="ghost">Mark not applicable</Button></div>
          </article>
        </section>

        <section className="style-section" aria-labelledby="table-title">
          <h2 id="table-title">Responsive evidence table</h2>
          <div className="overflow-x-auto rounded-xl border border-border"><table className="evidence-table"><caption className="sr-only">Example findings and review states</caption><thead><tr><th scope="col">Finding</th><th scope="col">Location</th><th scope="col">Review</th></tr></thead><tbody><tr><th scope="row">Candidate email field</th><td data-label="Location"><code>auth.ts:18</code></td><td data-label="Review"><StatusBadge tone="warning">Needs review</StatusBadge></td></tr><tr><th scope="row">Camera frame upload</th><td data-label="Location"><code>exam.tsx:42</code></td><td data-label="Review"><StatusBadge tone="info">In progress</StatusBadge></td></tr></tbody></table></div>
        </section>

        <section className="style-section" aria-labelledby="locales-title">
          <h2 id="locales-title">Language sample</h2>
          <div className="grid gap-3 md:grid-cols-2"><p className="locale-card" lang="te"><span className="eyebrow">తెలుగు</span><br />DPDP Fixer ఆచరణాత్మక సహాయం అందిస్తుంది; ఇది న్యాయ సలహా కాదు.</p><p className="locale-card" lang="hi"><span className="eyebrow">हिन्दी</span><br />DPDP Fixer व्यावहारिक मदद देता है, कानूनी सलाह नहीं।</p></div>
        </section>

        <section className="style-section" aria-labelledby="tokens-title">
          <h2 id="tokens-title">Colour roles</h2>
          <ul className="token-list"><li><span className="swatch swatch-primary" /> Primary action · teal</li><li><span className="swatch swatch-accent" /> Attention · amber</li><li><span className="swatch swatch-danger" /> Destructive or blocked · red</li><li><span className="swatch swatch-success" /> Confirmed · green</li></ul>
        </section>
      </main>
    </div>
  );
}
