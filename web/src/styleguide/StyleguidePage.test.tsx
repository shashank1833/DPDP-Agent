import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import axe from "axe-core";
import { beforeEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { App } from "../routes/App";

function renderStyleguide() {
  return render(<MemoryRouter initialEntries={["/styleguide"]}><App /></MemoryRouter>);
}

describe("styleguide", () => {
  beforeEach(() => localStorage.clear());

  it("shows the reviewed UI foundations and legal-help banner", () => {
    renderStyleguide();
    expect(screen.getByRole("heading", { name: "Component styleguide" })).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("not legal advice");
    expect(screen.getByRole("heading", { name: "Form controls" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Example findings and review states" })).toBeInTheDocument();
  });

  it("lets the user switch themes", async () => {
    const user = userEvent.setup();
    renderStyleguide();
    await user.click(screen.getByRole("button", { name: "Switch to dark theme" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    expect(localStorage.getItem("dpdp-theme")).toBe("dark");
  });

  it("has no axe violations in the initial styleguide view", async () => {
    const { container } = renderStyleguide();
    const results = await axe.run(container, { rules: { "color-contrast": { enabled: false } } });
    expect(results.violations).toEqual([]);
  });

  it("keeps specified text and action colour pairs above WCAG AA contrast", () => {
    const luminance = (hex: string) => {
      const channels = hex.match(/[0-9a-f]{2}/gi)!.map((part) => parseInt(part, 16) / 255);
      const linear = channels.map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
      return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2];
    };
    const contrast = (first: string, second: string) => {
      const values = [luminance(first), luminance(second)].sort((a, b) => b - a);
      return (values[0] + 0.05) / (values[1] + 0.05);
    };
    const css = readFileSync(resolve(process.cwd(), "src", "styles.css"), "utf8");
    const light = css.match(/:root\s*\{([^}]+)\}/)?.[1] ?? "";
    const dark = css.match(/:root\[data-theme="dark"\]\s*\{([^}]+)\}/)?.[1] ?? "";
    const token = (block: string, name: string) => block.match(new RegExp(`${name}:\\s*(#[0-9A-Fa-f]{6})`))?.[1] ?? "";
    for (const theme of [light, dark]) {
      expect(contrast(token(theme, "--color-ink"), token(theme, "--color-bg"))).toBeGreaterThanOrEqual(4.5);
      expect(contrast(token(theme, "--color-ink-muted"), token(theme, "--color-bg"))).toBeGreaterThanOrEqual(4.5);
      expect(contrast(token(theme, "--color-on-primary"), token(theme, "--color-primary"))).toBeGreaterThanOrEqual(4.5);
      for (const status of ["success", "warning", "danger", "info"]) {
        expect(contrast(token(theme, `--color-${status}`), token(theme, "--color-surface"))).toBeGreaterThanOrEqual(4.5);
      }
    }
  });
});
