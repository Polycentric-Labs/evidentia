import { type Page, expect, test as base } from "@playwright/test";

import { TOKEN } from "./servers";

/**
 * Fails a test in which the browser blocked something under the server's content
 * security policy, or in which a script of the page threw.
 */
export const test = base.extend<{ violations: string[] }>({
  violations: [
    async ({ context }, use) => {
      const seen: string[] = [];
      context.on("console", (message) => {
        if (message.text().includes("Content Security Policy"))
          seen.push(message.text());
      });
      context.on("weberror", (error) => seen.push(String(error.error())));
      await use(seen);
      expect(seen).toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

export const field = (page: Page) => page.getByLabel("API token");
/** The navigation is there on every page of the console and never beside the form. */
export const pages = (page: Page) => page.getByLabel("Primary navigation");

export async function signIn(page: Page, token = TOKEN) {
  await field(page).fill(token);
  await field(page).press("Enter");
}

export const ROUTES = [
  "/",
  "/dashboard",
  "/frameworks",
  "/frameworks/nist-csf-2.0",
  "/catalog",
  "/collect",
  "/gap/analyze",
  "/gap/diff",
  "/risk/generate",
  "/risk/quantify",
  "/explain",
  "/poam",
  "/conmon",
  "/tprm",
  "/integrations",
  "/governance",
  "/retention",
  "/evidence",
  "/model-risk",
  "/ai-gov",
  "/ai-gov/acquisitions",
  "/oscal",
  "/traceability",
  "/settings",
  "/no-such-page",
];
