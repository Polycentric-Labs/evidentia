import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { expect, test } from "./console";
import { type Running, startApi } from "./servers";

// The answers are the server's own here. The unit tests of the pages use made-up ones.
test.describe("what the pages make of an answer", () => {
  let api: Running;
  test.beforeAll(async () => {
    api = await startApi();
  });
  test.afterAll(() => api.stop());

  test("a report that was cut off is an incomplete run", async ({ page }) => {
    const report = readFileSync(
      new URL("../../../../tests/fixtures/scans/greenbone-sample.xml", import.meta.url),
      "utf8",
    );
    const run = page.getByRole("status").or(page.getByRole("alert"));
    await page.goto(`${api.local}/collect`);
    await page.getByRole("tab", { name: "Greenbone report" }).click();

    await page.getByLabel("Greenbone XML").fill(report);
    await page.getByRole("button", { name: "Ingest Greenbone scan" }).click();
    await expect(run.filter({ hasText: "Complete run" })).toBeVisible();

    const cut = report.replace(
      '<results start="1" max="-1">',
      '<result_count><filtered>5000</filtered></result_count><results start="1" max="2">',
    );
    expect(cut).not.toBe(report);
    await page.getByLabel("Greenbone XML").fill(cut);
    await page.getByRole("button", { name: "Ingest Greenbone scan" }).click();
    const alert = page.getByRole("alert").filter({ hasText: "Incomplete run" });
    await expect(alert).toContainText("the source has more");
    await expect(page.getByText("Complete run", { exact: true })).toHaveCount(0);
  });

  test("the native bundle on disk has the digest of the answer", async ({
    page,
  }) => {
    const digest = (bytes: Buffer) =>
      createHash("sha256").update(bytes).digest("hex");
    await page.goto(`${api.local}/frameworks/cisa-scuba`);
    const answered = page.waitForResponse((response) =>
      response.url().includes("/native-source?"),
    );
    await page.getByRole("button", { name: "Load native source" }).click();
    const url = (await answered).url();
    const button = page.getByRole("button", { name: "Download native bundle" });
    await expect(button).toBeEnabled();
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      button.click(),
    ]);
    const sent = Buffer.from(await (await fetch(url)).arrayBuffer());
    // Without such a character the file could be right by accident.
    expect(sent.toString("utf8")).toMatch(/[^ -~\s]/);
    expect(digest(readFileSync(await download.path()))).toBe(digest(sent));
  });

  test("a document with nothing to check is not verified", async ({ page }) => {
    await page.goto(`${api.local}/oscal`);
    await page
      .getByLabel("OSCAL Assessment Result (JSON)")
      .fill('{"assessment-results": {"uuid": "ar-1"}}');
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page.getByText("Not verified", { exact: true })).toBeVisible();
    await expect(page.getByText("This is not a pass.")).toBeVisible();
  });
});
