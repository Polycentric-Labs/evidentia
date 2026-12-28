import { defineConfig, devices } from "@playwright/test";

/**
 * Browser tests of the built console against the real API server.
 *
 * Build the console first with `npm run build`, and the demo with
 * `VITE_DEMO=true npx vite build --outDir dist-demo`. The tests start the servers that
 * they need, see tests/e2e/servers.ts, with the Python of the repository's .venv or the
 * one that EVIDENTIA_E2E_PYTHON names. The servers listen on 127.0.0.1 only and keep
 * their files in a temporary folder.
 *
 * The server takes a browser for a stranger when the Host is not a loopback name.
 * Chromium resolves `console.test` to this computer, so no second one is needed.
 */
export default defineConfig({
  testDir: "tests/e2e",
  testMatch: "*.e2e.ts",
  outputDir: "test-results",
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 2,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  use: {
    ...devices["Desktop Chrome"],
    // A trace would hold the Authorization header. The token is a throwaway, but the
    // habit is not.
    trace: "off",
    launchOptions: {
      args: ["--host-resolver-rules=MAP console.test 127.0.0.1"],
      // For a computer that has another build of Chromium than this Playwright wants.
      executablePath: process.env.EVIDENTIA_E2E_BROWSER || undefined,
    },
  },
});
