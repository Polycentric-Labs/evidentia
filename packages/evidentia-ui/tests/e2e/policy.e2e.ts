import { ROUTES, expect, pages, test } from "./console";
import { type Running, TOKEN, startApi, startProxy, startStatic } from "./servers";

/**
 * The `test` of ./console fails when the browser reports a violation, so opening a page
 * is the check. The first test shows that a violation would be seen.
 */
test.describe("the content security policy", () => {
  let api: Running;
  let proxy: Running;
  test.beforeAll(async () => {
    api = await startApi({ token: TOKEN });
    // The case that the default is for: a loopback bind behind a proxy.
    proxy = await startProxy(api, TOKEN);
  });
  test.afterAll(async () => {
    await proxy.stop();
    await api.stop();
  });

  test("stops an injected inline script", async ({ page, violations }) => {
    await page.goto(proxy.stranger);
    await expect(pages(page)).toBeVisible();
    await page.evaluate(() => {
      const script = document.createElement("script");
      script.textContent = "document.title = 'injected'";
      document.head.append(script);
      const image = document.createElement("img");
      image.setAttribute("onerror", "document.title = 'injected'");
      image.src = "data:,";
      document.body.append(image);
    });
    await expect.poll(() => violations.length).toBeGreaterThanOrEqual(2);
    expect(await page.title()).not.toBe("injected");
    violations.length = 0;
  });

  test("every page works under it", async ({ page }) => {
    const response = await page.goto(proxy.stranger);
    const headers = response!.headers();
    expect(headers["content-security-policy"]).toContain("script-src 'self';");
    expect(headers["strict-transport-security"]).toBeUndefined();
    for (const route of ROUTES) {
      await test.step(route, async () => {
        await page.goto(proxy.stranger + route);
        await expect(pages(page)).toBeVisible();
        await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
        await page.waitForLoadState("networkidle");
      });
    }
  });

  test("the saved theme is there before the console starts", async ({ page }) => {
    await page.goto(proxy.stranger);
    await page.evaluate(() => localStorage.setItem("evidentia-theme", "dark"));
    // Without the console's own script only the blocking one can set the class.
    await page.route("**/assets/*.js", (route) => route.abort());
    await page.reload({ waitUntil: "commit" });
    await expect(page.locator("html")).toHaveClass(/dark/);
  });

  // The viewers come from a CDN. A stand-in keeps the test independent of it: the browser
  // applies the policy to the address before it asks for the file.
  for (const [path, started] of [
    ["/api/docs", "swagger"],
    ["/api/redoc", "redoc"],
  ]) {
    test(`${path} loads and starts its viewer`, async ({ page }) => {
      const asked: string[] = [];
      await page.route(
        (url) => url.hostname !== "console.test",
        (route) => {
          const url = route.request().url();
          asked.push(url);
          return route.fulfill(
            url.endsWith(".js")
              ? {
                  contentType: "text/javascript",
                  body: `
                    window.SwaggerUIBundle = () => { document.title = "swagger"; };
                    window.SwaggerUIBundle.presets = {};
                    if (document.querySelector("redoc")) document.title = "redoc";
                    new Worker(URL.createObjectURL(new Blob([""]))).terminate();`.replace(
                    started === "swagger" ? /new Worker.*/ : /^$/,
                    "",
                  ),
                }
              : { contentType: "text/css", body: "" },
          );
        },
      );
      await page.goto(proxy.stranger + path);
      await expect(page).toHaveTitle(started);
      expect(asked.length).toBeGreaterThan(1);
    });
  }
});

test("the demo shows no sign-in and sends nothing", async ({ page }) => {
  const demo = await startStatic("dist-demo");
  try {
    const sent: string[] = [];
    page.on("request", (request) => {
      const { origin, pathname } = new URL(request.url());
      if (origin !== demo.stranger || pathname.startsWith("/api/"))
        sent.push(request.url());
    });
    for (const route of [...ROUTES, "/demo", "/demo/fda"]) {
      await test.step(route, async () => {
        await page.goto(demo.stranger + route);
        await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
        await expect(page.getByLabel("API token")).toHaveCount(0);
        await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
      });
    }
    expect(sent).toEqual([]);
  } finally {
    await demo.stop();
  }
});
