import type { ReactNode } from "react";

export function StatusBadge({ tone, children }: { tone: "success" | "warning" | "danger" | "info"; children: ReactNode }) {
  const mark = { success: "✓", warning: "!", danger: "×", info: "·" }[tone];
  return <span className={`status-badge status-${tone}`}><span aria-hidden="true">{mark}</span> {children}</span>;
}
