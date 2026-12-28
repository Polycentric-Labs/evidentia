import type { Page } from "@playwright/test";

import { expect, field, pages, signIn, test } from "./console";
import {
  OTHER_TOKEN,
  type Running,
  TOKEN,
  startApi,
  startModel,
  startProxy,
} from "./servers";

/** Everything the browser keeps or shows, in which the token must not be found. */
const kept = (page: Page) =>
  page.evaluate(async () =>
    JSON.stringify([
      { ...localStorage },
      { ...sessionStorage },
      document.cookie,
      await indexedDB.databases(),
      // Absent on plain http from another computer.
      await globalThis.caches?.keys(),
      location.href,
      history.state,
      document.documentElement.outerHTML,
      performance.getEntries().map((entry) => entry.name),
    ]),
  );

test.describe("a server with a token", () => {
  let api: Running;
  test.beforeAll(async () => {
    api = await startApi({ token: TOKEN });
  });
  test.afterAll(() => api.stop());

  test("asks another computer once, and a reload asks again", async ({ page }) => {
    const requests: { url: string; authorization?: string }[] = [];
    page.on("request", (request) =>
      requests.push({
        url: request.url(),
        authorization: request.headers().authorization,
      }),
    );
    await page.goto(`${api.stranger}/frameworks`);
    await expect(field(page)).toBeFocused();
    await expect(pages(page)).toHaveCount(0);
    await expect(page.getByText(/crosses the network unencrypted/)).toBeVisible();
    await expect(page.getByRole("link", { name: /proxy/ })).toHaveAttribute(
      "href",
      /air-gapped\.md#several-people-behind-nginx$/,
    );

    requests.length = 0;
    await signIn(page);
    await expect(pages(page)).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toContainText(
      "Frameworks",
    );
    await page.getByRole("link", { name: "Settings" }).first().click();
    await expect(page).toHaveURL(/\/settings$/);
    await page.waitForLoadState("networkidle");

    const toApi = requests.filter(({ url }) => new URL(url).pathname.startsWith("/api/"));
    expect(toApi.length).toBeGreaterThan(3);
    for (const { url, authorization } of requests)
      expect([url, authorization]).toEqual([
        url,
        toApi.some((sent) => sent.url === url) ? `Bearer ${TOKEN}` : undefined,
      ]);
    expect(await kept(page)).not.toContain(TOKEN);

    await page.reload();
    await expect(field(page)).toBeFocused();
    await expect(field(page)).toHaveValue("");
  });

  test("over plain http it says which parts cannot work, and why", async ({
    page,
  }) => {
    const reason = page
      .getByRole("alert")
      .filter({ hasText: "only on a page that came over https or from localhost" });

    await page.goto(`${api.stranger}/frameworks/cisa-scuba`);
    expect(await page.evaluate(() => isSecureContext)).toBe(false);
    await expect(page.getByText(/need https or localhost/)).toBeVisible();
    await signIn(page);
    await expect(reason).toContainText("cisa-scuba");
    await expect(page.getByText("Framework not found")).toHaveCount(0);

    await page.getByRole("link", { name: "Collect" }).first().click();
    await page.getByRole("tab", { name: "SCAP" }).click();
    await expect(reason).toBeVisible();
    await expect(page.getByRole("button", { name: "Collect SCAP" })).toBeDisabled();
    await page.getByRole("tab", { name: "Release cadence" }).click();
    await expect(reason).toBeVisible();
    await expect(page.getByRole("button", { name: "Observe releases" })).toBeDisabled();

    // The same page from this computer. Nothing is missing there.
    await page.goto(`${api.local}/frameworks/cisa-scuba`);
    await signIn(page);
    await expect(page.getByRole("button", { name: "Load native source" })).toBeEnabled({
      timeout: 60_000,
    });
    await expect(reason).toHaveCount(0);
  });

  test("copies the starter files, or selects them where it may not", async ({
    context,
    page,
  }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: api.local,
    });
    const copy = page.getByRole("button", { name: "Copy evidentia.yaml" });
    const text = page.locator("pre", { hasText: "organization:" });
    const open = async (address: string) => {
      await page.goto(address);
      await signIn(page);
      await page.getByRole("button", { name: "Start wizard" }).click();
      await page.getByLabel("Organization name").fill("Example");
      await page.getByRole("button", { name: "Preview starter files" }).click();
      await copy.click();
    };

    await open(api.stranger);
    await expect(page.getByRole("alert")).toContainText(
      "only on a page that came over https or from localhost",
    );
    await expect(copy).toHaveText("Copy");
    expect(await page.evaluate(() => getSelection()?.toString().trim())).toBe(
      (await text.innerText()).trim(),
    );

    await open(api.local);
    await expect(copy).toHaveText("Copied");
    await expect(page.getByRole("alert")).toHaveCount(0);
    // The clipboard of Windows ends its lines with CRLF.
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied.replaceAll("\r\n", "\n")).toBe(await text.textContent());
  });

  test("asks a browser on the same computer too, without the warning", async ({
    page,
  }) => {
    await page.goto(api.local);
    await expect(field(page)).toBeFocused();
    await expect(page.getByText(/unencrypted/)).toHaveCount(0);
    await signIn(page);
    await expect(pages(page)).toBeVisible();
  });

  test("forgets a wrong token, says so and takes the right one", async ({ page }) => {
    await page.goto(api.stranger);
    const button = page.getByRole("button", { name: "Sign in" });
    await expect(button).toBeVisible();
    const warning = page.getByText(/crosses the network unencrypted/);
    const places = async () => [
      await button.boundingBox(),
      await warning.boundingBox(),
    ];
    const before = await places();
    await signIn(page, OTHER_TOKEN);
    await expect(page.getByRole("alert")).toContainText("refused this token");
    // The message has its room before it is there, so nothing moves.
    expect(await places()).toEqual(before);
    await expect(field(page)).toHaveValue("");
    await expect(field(page)).toBeFocused();
    await expect(pages(page)).toHaveCount(0);
    expect(await kept(page)).not.toContain(OTHER_TOKEN);
    await signIn(page);
    await expect(pages(page)).toBeVisible();
  });

  test("signs out, and the back button brings nothing back", async ({ page }) => {
    await page.goto(`${api.stranger}/frameworks`);
    await signIn(page);
    const data = page.getByText("nist-csf-2.0").first();
    await expect(data).toBeVisible();
    await page.getByRole("link", { name: "Settings" }).first().click();
    await expect(page).toHaveURL(/\/settings$/);

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("alert")).toContainText("signed out");
    await expect(field(page)).toBeFocused();
    await page.goBack();
    await expect(page).toHaveURL(/\/frameworks$/);
    await expect(field(page)).toBeVisible();
    await expect(data).toHaveCount(0);
    await page.goForward();
    await expect(field(page)).toBeVisible();
    await expect(pages(page)).toHaveCount(0);
  });

  test("leaving the console and coming back asks again", async ({ page }) => {
    await page.goto(`${api.stranger}/frameworks`);
    await signIn(page);
    await expect(page.getByText("nist-csf-2.0").first()).toBeVisible();
    await page.goto("about:blank");
    await page.goBack();
    await expect(field(page)).toBeVisible();
    await expect(page.getByText("nist-csf-2.0")).toHaveCount(0);
  });

  test("opens the gated forms once signed in", async ({ page }) => {
    await page.goto(`${api.stranger}/collect`);
    await expect(page.getByText("Collectors disabled")).toHaveCount(0);
    await signIn(page);
    await expectGates(page, "open");
  });
});

test.describe("a server without a token", () => {
  let api: Running;
  test.beforeAll(async () => {
    api = await startApi();
  });
  test.afterAll(() => api.stop());

  test("asks a local browser nothing and names its role", async ({ page }) => {
    await page.goto(api.local);
    await expect(pages(page)).toBeVisible();
    await expect(page.getByText(/only this computer can use this server/)).toContainText(
      "Role of this session: editor.",
    );
    await expect(field(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
  });

  test("draws the frame of the page once and never flashes the form", async ({
    page,
  }) => {
    await page.addInitScript(() => {
      const seen = new Set<string>();
      Object.assign(window, { seen });
      const look = () => {
        const top = (selector: string) => {
          const element = document.querySelector(selector);
          return element && Math.round(element.getBoundingClientRect().top);
        };
        const header = top("header");
        if (header !== null) seen.add(`header ${header}, navigation ${top("nav")}`);
        if (document.querySelector("input[type=password]")) seen.add("sign-in form");
        requestAnimationFrame(look);
      };
      requestAnimationFrame(look);
    });
    await page.goto(`${api.local}/settings`);
    await expect(page.getByText(/Role of this session/)).toBeVisible();
    await page.waitForLoadState("networkidle");
    const seen = await page.evaluate(() => [
      ...(window as unknown as { seen: Set<string> }).seen,
    ]);
    // One place for the header means that the line above it was there from the start.
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatch(/^header [1-9]/);
  });

  test("keeps the gated forms closed for a local browser", async ({ page }) => {
    await page.goto(`${api.local}/collect`);
    await expectGates(page, "closed");
  });

  test("tells another computer what the operator has to set", async ({ page }) => {
    await page.goto(`${api.stranger}/frameworks`);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "This server answers only its own computer",
    );
    await expect(page.getByRole("main")).toContainText("--auth-token-file");
    await expect(page.getByRole("main")).toContainText(
      "EVIDENTIA_API_AUTH_TOKEN_FILE",
    );
    await expect(field(page)).toHaveCount(0);
    await expect(pages(page)).toHaveCount(0);
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByRole("main")).toContainText("--auth-token-file");
  });

  test("shows the server's own message for what the role may not do", async ({
    page,
  }) => {
    await page.goto(`${api.local}/settings`);
    await page.getByRole("button", { name: /save/i }).click();
    await expect(page.getByText("Save failed")).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("--loopback-role");
  });
});

test("a caller who may read nothing sees the server's message and no empty page", async ({
  page,
}) => {
  const api = await startApi({ env: { EVIDENTIA_API_LOOPBACK_ROLE: "deny" } });
  try {
    await page.goto(`${api.local}/frameworks`);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "You may not read anything here",
    );
    await expect(page.getByRole("main")).toContainText("--loopback-role");
    await expect(pages(page)).toHaveCount(0);
  } finally {
    await api.stop();
  }
});

test("behind a proxy that adds the token nothing is asked and the gates are open", async ({
  page,
}) => {
  const api = await startApi({ token: TOKEN });
  const proxy = await startProxy(api, TOKEN);
  try {
    await page.goto(`${proxy.stranger}/collect`);
    await expect(pages(page)).toBeVisible();
    await expect(field(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
    await expect(page.getByText(/No API token is set/)).toHaveCount(0);
    await expectGates(page, "open");
  } finally {
    await proxy.stop();
    await api.stop();
  }
});

test("a server that comes back with another token asks for it", async ({ page }) => {
  let api = await startApi({ token: TOKEN });
  try {
    await page.goto(`${api.stranger}/settings`);
    await signIn(page);
    await expect(pages(page)).toBeVisible();
    // Nothing is under way, so the click below sends the first request with the old token.
    await page.waitForLoadState("networkidle");
    const { port } = api;
    await api.stop();
    api = await startApi({ token: OTHER_TOKEN, port });
    await page.getByRole("link", { name: "Frameworks" }).first().click();
    await expect(page.getByRole("alert")).toContainText("refused this token");
    await expect(pages(page)).toHaveCount(0);
    await signIn(page, OTHER_TOKEN);
    await expect(page.getByText("nist-csf-2.0").first()).toBeVisible();
  } finally {
    await api.stop();
  }
});

test("a stream carries the token, and signing out ends it", async ({ page }) => {
  const model = await startModel();
  const api = await startApi({
    token: TOKEN,
    env: { EVIDENTIA_LLM_MODEL: "ollama/e2e", OLLAMA_API_BASE: model.local },
  });
  try {
    await page.goto(`${api.stranger}/explain`);
    await signIn(page);
    await page.getByRole("radio", { name: /^nist-csf-2\.0 / }).click();
    await page.getByLabel("Control id").fill("GV.OC-01");
    await page.getByRole("button", { name: "Explain" }).click();
    const first = await model.asked();
    await expect(page.getByText("Explaining…")).toBeVisible();
    first.answer();
    await expect(page.getByText(/The model says hello/)).toBeVisible();

    await page.getByLabel(/Bypass cache/).click();
    const ended = page.waitForEvent("requestfailed", (request) =>
      request.url().includes("/api/explain/"),
    );
    await page.getByRole("button", { name: "Explain" }).click();
    const second = await model.asked();
    await page.getByRole("button", { name: "Sign out" }).click();
    expect((await ended).failure()?.errorText).toBe("net::ERR_ABORTED");
    await expect(field(page)).toBeFocused();
    second.answer();
    await expect(page.getByText(/The model says hello/)).toHaveCount(0);
  } finally {
    await api.stop();
    await model.stop();
  }
});

/** What `auth_configured` opens. Starts on /collect. */
async function expectGates(page: Page, state: "open" | "closed") {
  const open = state === "open";
  const visible = (text: string, shown: boolean) =>
    expect(page.getByText(text).first()).toBeVisible({ visible: shown });
  await visible("Credentials are server-side", true);
  await visible("Collectors disabled", !open);
  await visible("Running hits an external API with server-side credentials.", open);

  await page.getByRole("link", { name: "Integrations" }).first().click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Integrations");
  await visible("External writes are disabled", !open);

  await page.getByRole("link", { name: /monitor/i }).first().click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Continuous Monitoring",
  );
  await visible("Current authentication is required before this operation.", !open);
}
