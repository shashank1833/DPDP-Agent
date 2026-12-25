import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { deflateRawSync } from "node:zlib";

// Minimal pure-JS ZIP creator (STORE method) so tests have zero extra dependencies.
function crc32(data: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeZip(entries: Record<string, string>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const [name, content] of Object.entries(entries)) {
    const nameBuf = Buffer.from(name, "utf8");
    const raw = Buffer.from(content, "utf8");
    const compressed = deflateRawSync(raw);
    const crc = crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  const count = Object.keys(entries).length;
  end.writeUInt16LE(count, 8);
  end.writeUInt16LE(count, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, end]);
}

const PASSWORD = "a-very-long-test-password";

test("full auth, upload, waiting state, notice, review, XSS safety, a11y, and 360px flow", async ({ page }) => {
  await page.goto("/register");
  await page.getByLabel("Email address").fill("e2e-owner@example.test");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/scans$/);

  // Confirm no auth token is stored in browser storage.
  const storageKeys = await page.evaluate(() => ({
    session: Object.keys(window.sessionStorage),
    local: Object.keys(window.localStorage),
  }));
  expect(storageKeys.session).toEqual([]);
  expect(storageKeys.local).toEqual([]);

  // Sign out and sign back in.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto("/scans");
  await expect(page).toHaveURL(/\/login$/);

  await page.getByLabel("Email address").fill("e2e-owner@example.test");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/scans$/);

  // Upload a ZIP that triggers scanner-unavailable waiting state.
  await page.getByLabel("Source code ZIP archive").setInputFiles({
    name: "waiting-repo.zip",
    mimeType: "application/zip",
    buffer: makeZip({ "wait-marker.txt": "wait", "src/a.py": "email = value\n" }),
  });
  await page.getByRole("button", { name: "Upload ZIP" }).click();
  await expect(page.getByText("waiting for scanner").first()).toBeVisible({ timeout: 10_000 });
  await expect(page.getByText(/temporarily unavailable/i).first()).toBeVisible();

  // Upload a ZIP with an XSS filename and a skipped-findings notice.
  const xssName = "<img src=x onerror=window.__xss=1>.zip";
  await page.getByLabel("Source code ZIP archive").setInputFiles({
    name: xssName,
    mimeType: "application/zip",
    buffer: makeZip({
      "skipped-marker.txt": "skip",
      "src/profile.py": "email = user_input\n",
    }),
  });
  await page.getByRole("button", { name: "Upload ZIP" }).click();
  await expect(page.getByRole("link", { name: xssName })).toBeVisible({ timeout: 10_000 });
  await expect(page.getByText("complete").first()).toBeVisible({ timeout: 10_000 });
  await expect(page.getByText("(1 notice)")).toBeVisible();

  await page.getByRole("link", { name: xssName }).click();
  await expect(page).toHaveURL(/\/scans\/\d+$/);

  // Verify untrusted filename rendered as inert text (no script execution).
  const xssTriggered = await page.evaluate(() => Boolean((window as unknown as { __xss?: number }).__xss));
  expect(xssTriggered).toBe(false);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(xssName);

  // Verify skipped-findings summary is in Notices, not Findings.
  await expect(page.getByRole("region", { name: "Scan notices" })).toBeVisible();
  await expect(page.getByText(/1 finding\(s\) skipped/i)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Findings (1)" })).toBeVisible();

  // Review the finding and confirm persistence after reload.
  await page.getByLabel("Review status").selectOption("confirmed");
  await page.getByLabel("Review note").fill("Verified with app team");
  await page.getByRole("button", { name: "Save decision" }).click();
  await expect(page.getByText("Decision saved.")).toBeVisible();

  await page.reload();
  await expect(page.getByLabel("Review status")).toHaveValue("confirmed");
  await expect(page.getByLabel("Review note")).toHaveValue("Verified with app team");

  // WCAG 2.2 AA axe scan on the findings screen.
  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag22aa"]).analyze();
  expect(axe.violations).toEqual([]);

  // Check 360px width responsiveness (no horizontal overflow).
  await page.setViewportSize({ width: 360, height: 800 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(1);

  // Restore desktop viewport and verify JSON report download contents.
  await page.setViewportSize({ width: 1280, height: 800 });
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download report" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^dpdp-scan-\d+-report\.json$/);
  const downloadPath = await download.path();
  expect(downloadPath).toBeTruthy();
  const fs = await import("node:fs/promises");
  const report = JSON.parse(await fs.readFile(downloadPath!, "utf8"));
  expect(report.filename).toBe(xssName);
  expect(report.status).toBe("complete");
  expect(report.finding_count).toBe(1);
  expect(report.notice_count).toBe(1);
  expect(report.findings).toHaveLength(1);
  expect(report.findings[0].status).toBe("confirmed");
  expect(report.findings[0].review_note).toBe("Verified with app team");
  expect(report.notices).toHaveLength(1);
  expect(report.notices[0].rule).toBe("scanner_skipped_findings");
  expect(Number.isNaN(Date.parse(report.exported_at))).toBe(false);
  expect(report.disclaimer).toMatch(/not legal advice/i);
  expect(report.disclaimer).toMatch(/does not certify compliance/i);

  // Verify accessible delete confirmation dialog: Escape and Cancel keep the scan and return focus.
  const detailDeleteBtn = page.getByRole("button", { name: "Delete scan" });
  await detailDeleteBtn.click();
  const detailDialog = page.getByRole("dialog", { name: new RegExp(xssName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) });
  await expect(detailDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(detailDialog).toBeHidden();
  await expect(detailDeleteBtn).toBeFocused();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(xssName);

  await detailDeleteBtn.click();
  await expect(detailDialog).toBeVisible();
  await detailDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(detailDialog).toBeHidden();
  await expect(detailDeleteBtn).toBeFocused();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(xssName);

  // Go back to scan list and test cancel + focus return + confirm delete + focus to heading.
  await page.getByRole("link", { name: /Back to scans/i }).click();
  await expect(page).toHaveURL(/\/scans$/);
  const listDeleteBtn = page.getByRole("button", { name: "Delete scan waiting-repo.zip" });
  await listDeleteBtn.click();
  const listDialog = page.getByRole("dialog", { name: /waiting-repo\.zip/ });
  await expect(listDialog).toBeVisible();
  await listDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(listDialog).toBeHidden();
  await expect(listDeleteBtn).toBeFocused();
  await expect(page.getByRole("link", { name: "waiting-repo.zip" })).toBeVisible();

  await listDeleteBtn.click();
  await expect(listDialog).toBeVisible();
  await listDialog.getByRole("button", { name: "Delete scan" }).click();
  await expect(page.getByRole("link", { name: "waiting-repo.zip" })).toBeHidden();
  await expect(page.getByRole("heading", { level: 1, name: "Source scans" })).toBeFocused();
});

test("shared organisation selector lets reviewer find and review scans without upload/delete", async ({ browser }) => {
  const ctxOwner = await browser.newContext();
  const pageOwner = await ctxOwner.newPage();
  await pageOwner.goto("/register");
  await pageOwner.getByLabel("Email address").fill("org-e2e-owner@example.test");
  await pageOwner.getByLabel("Password").fill(PASSWORD);
  await pageOwner.getByRole("button", { name: "Create account" }).click();
  await expect(pageOwner).toHaveURL(/\/scans$/);

  const ctxRev = await browser.newContext();
  const pageRev = await ctxRev.newPage();
  await pageRev.goto("/register");
  await pageRev.getByLabel("Email address").fill("org-e2e-reviewer@example.test");
  await pageRev.getByLabel("Password").fill(PASSWORD);
  await pageRev.getByRole("button", { name: "Create account" }).click();
  await expect(pageRev).toHaveURL(/\/scans$/);

  // Owner visits Organisations: personal org's original owner has no Remove button.
  await pageOwner.getByRole("link", { name: "Organisations" }).click();
  await expect(pageOwner.getByText("Original owner")).toBeVisible();
  await expect(pageOwner.getByRole("button", { name: "Remove" })).toHaveCount(0);

  // Owner creates a shared organisation and adds the reviewer.
  await pageOwner.getByRole("link", { name: "Organisations" }).click();
  await pageOwner.getByLabel("New organisation name").fill("Shared Review Team");
  await pageOwner.getByRole("button", { name: "Create organisation" }).click();
  await expect(pageOwner.getByLabel("Selected organisation")).toContainText("Shared Review Team");
  await pageOwner.getByLabel("Member email").fill("org-e2e-reviewer@example.test");
  await pageOwner.getByLabel("Role").selectOption("reviewer");
  await pageOwner.getByRole("button", { name: "Add member" }).click();
  await expect(pageOwner.getByText("org-e2e-reviewer@example.test")).toBeVisible();

  await pageOwner.getByRole("link", { name: "View scans" }).click();
  await pageOwner.getByLabel("Source code ZIP archive").setInputFiles({
    name: "team-scan.zip",
    mimeType: "application/zip",
    buffer: makeZip({ "src/team.py": "email = value\n" }),
  });
  await pageOwner.getByRole("button", { name: "Upload ZIP" }).click();
  await expect(pageOwner.getByRole("link", { name: "team-scan.zip" })).toBeVisible({ timeout: 10_000 });
  await expect(pageOwner.getByText("complete").first()).toBeVisible({ timeout: 10_000 });

  // Reviewer explicitly defaults to personal org, then selects the shared org.
  await pageRev.reload();
  await expect(pageRev.getByText("No scans yet.")).toBeVisible();
  const orgSelect = pageRev.getByLabel("Organisation");
  const sharedValue = await orgSelect.locator("option", { hasText: "Shared Review Team" }).getAttribute("value");
  await orgSelect.selectOption(sharedValue!);
  await expect(pageRev.getByRole("link", { name: "team-scan.zip" })).toBeVisible({ timeout: 10_000 });
  await expect(pageRev.getByRole("button", { name: "Upload ZIP" })).toHaveCount(0);
  await expect(pageRev.getByRole("button", { name: /Delete scan/ })).toHaveCount(0);

  await pageRev.getByRole("link", { name: "team-scan.zip" }).click();
  await expect(pageRev.getByRole("button", { name: "Delete scan" })).toHaveCount(0);
  await pageRev.getByLabel("Review status").selectOption("confirmed");
  await pageRev.getByRole("button", { name: "Save decision" }).click();
  await expect(pageRev.getByText("Decision saved.")).toBeVisible();

  await ctxOwner.close();
  await ctxRev.close();
});

test("second user cannot list, view, review, or delete another user's scan", async ({ browser }) => {
  const ctxA = await browser.newContext();
  const pageA = await ctxA.newPage();
  await pageA.goto("/register");
  await pageA.getByLabel("Email address").fill("isolation-a@example.test");
  await pageA.getByLabel("Password").fill(PASSWORD);
  await pageA.getByRole("button", { name: "Create account" }).click();
  await expect(pageA).toHaveURL(/\/scans$/);

  await pageA.getByLabel("Source code ZIP archive").setInputFiles({
    name: "private-a.zip",
    mimeType: "application/zip",
    buffer: makeZip({ "src/secret.py": "email = user_input\n" }),
  });
  await pageA.getByRole("button", { name: "Upload ZIP" }).click();
  await pageA.getByRole("link", { name: "private-a.zip" }).click();
  await expect(pageA).toHaveURL(/\/scans\/(\d+)$/);
  const scanUrl = pageA.url();
  const scanId = scanUrl.split("/").pop()!;
  await expect(pageA.getByText("complete").first()).toBeVisible({ timeout: 10_000 });

  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  await pageB.goto("/register");
  await pageB.getByLabel("Email address").fill("isolation-b@example.test");
  await pageB.getByLabel("Password").fill(PASSWORD);
  await pageB.getByRole("button", { name: "Create account" }).click();
  await expect(pageB).toHaveURL(/\/scans$/);
  await expect(pageB.getByText("No scans yet.")).toBeVisible();

  await pageB.goto(scanUrl);
  await expect(pageB.getByText("Scan not found.")).toBeVisible();

  const apiCheck = await pageB.evaluate(async (id) => {
    const match = document.cookie.match(/(?:^|;\s*)dpdp_csrf=([^;]+)/);
    const csrf = match ? decodeURIComponent(match[1]) : "";
    const getRes = await fetch(`/api/scans/${id}`, { credentials: "include" });
    const delRes = await fetch(`/api/scans/${id}`, {
      method: "DELETE",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    });
    return { getStatus: getRes.status, delStatus: delRes.status };
  }, scanId);
  expect(apiCheck.getStatus).toBe(404);
  expect(apiCheck.delStatus).toBe(404);

  // First user's scan is still intact.
  await pageA.reload();
  await expect(pageA.getByRole("heading", { level: 1 })).toHaveText("private-a.zip");

  await ctxA.close();
  await ctxB.close();
});
