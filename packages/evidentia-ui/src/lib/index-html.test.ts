import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

const page = new DOMParser().parseFromString(
  readFileSync("index.html", "utf-8"),
  "text/html",
);

describe("index.html", () => {
  it("has no inline script and no handler, because the server's policy blocks both", () => {
    const scripts = [...page.querySelectorAll("script")];
    expect(scripts.length).toBeGreaterThan(0);
    for (const script of scripts) {
      expect(script.getAttribute("src")).toMatch(/^\//);
      expect(script.textContent).toBe("");
    }
    const handlers = [...page.querySelectorAll("*")].flatMap((element) =>
      element.getAttributeNames().filter((name) => name.startsWith("on")),
    );
    expect(handlers).toEqual([]);
  });

  it("sets the theme before the first paint, so the script blocks in the head", () => {
    const script = page.head.querySelector('script[src="/theme-init.js"]');
    expect(script).not.toBeNull();
    for (const late of ["defer", "async", "type"])
      expect(script!.hasAttribute(late)).toBe(false);
  });
});

describe("theme-init.js", () => {
  const run = () => {
    document.documentElement.classList.remove("dark");
    // The file is a classic script, so it runs here as the browser runs it.
    new Function(readFileSync("public/theme-init.js", "utf-8"))();
    return document.documentElement.classList.contains("dark");
  };
  const systemPrefersDark = (matches: boolean) =>
    vi.stubGlobal("matchMedia", () => ({ matches }));
  afterEach(() => {
    localStorage.clear();
    document.documentElement.classList.remove("dark");
    vi.unstubAllGlobals();
  });

  it.each([
    ["dark", false, true],
    ["light", true, false],
    [null, true, true],
    [null, false, false],
  ])("saved %s, system dark %s: dark %s", (saved, system, dark) => {
    systemPrefersDark(system);
    if (saved) localStorage.setItem("evidentia-theme", saved);
    expect(run()).toBe(dark);
  });

  it("stays light when the browser offers neither", () => {
    vi.stubGlobal("matchMedia", undefined);
    expect(run()).toBe(false);
  });
});
