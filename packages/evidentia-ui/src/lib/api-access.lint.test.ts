// @vitest-environment node
import { ESLint } from "eslint";
import { beforeAll, describe, expect, it } from "vitest";

/**
 * The console token is added in `src/lib/http.ts` and nowhere else, so the lint
 * configuration has to refuse every other way to send a request.
 */
const PAGE = "src/routes/ExamplePage.tsx";

let eslint: ESLint;
beforeAll(async () => {
  eslint = new ESLint();
  // The first use loads the whole configuration. On a busy runner that takes longer than a test may.
  await eslint.lintText("", { filePath: PAGE });
}, 60_000);

async function refusals(code: string, filePath: string): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath });
  return result.messages
    .filter((message) => message.severity === 2)
    .map((message) => message.message);
}

describe("requests outside src/lib/http.ts", () => {
  it.each([
    'export const r = fetch("/api/config");',
    'export const r = window.fetch("/api/config");',
    'export const r = globalThis.fetch("/api/config");',
    'export const r = self["fetch"]("/api/config");',
    "export const { fetch: send } = window;",
    'export const r = new XMLHttpRequest();',
    'export const r = new EventSource("/api/config");',
    'export const r = new WebSocket("ws://localhost/api/config");',
    'export const r = navigator.sendBeacon("/api/config");',
  ])("are refused: %s", async (code) => {
    const messages = await refusals(code, PAGE);
    expect(messages.join()).toContain("apiFetch");
  });

  it.each(["src/lib/http.ts", "src/routes/ExamplePage.test.tsx", "src/lib/demo/demo-api.ts"])(
    "stay allowed in %s",
    async (filePath) => {
      expect(
        await refusals('export const r = fetch("/api/config");', filePath),
      ).toEqual([]);
    },
  );

  it("does not get in the way of apiFetch", async () => {
    const code =
      'import { apiFetch } from "@/lib/http";\nexport const r = apiFetch("/api/config");';
    expect(await refusals(code, PAGE)).toEqual([]);
  });
});
