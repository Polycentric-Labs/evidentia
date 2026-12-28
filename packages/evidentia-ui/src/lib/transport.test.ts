import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

import { PROXY_RECIPE_URL, sendsInClear } from "@/lib/transport";

it.each([
  ["http:", "evidentia.internal", true],
  ["http:", "192.168.1.20", true],
  ["http:", "localhost.example.com", true],
  ["http:", "127.0.0.1.example.com", true],
  ["http:", "[fd00::1]", true],
  ["https:", "evidentia.internal", false],
  ["http:", "localhost", false],
  ["http:", "console.localhost", false],
  ["http:", "127.0.0.1", false],
  ["http:", "127.8.8.8", false],
  ["http:", "[::1]", false],
])("%s//%s sends the token in clear text: %s", (protocol, hostname, expected) => {
  expect(sendsInClear({ protocol, hostname })).toBe(expected);
});

it("links to a section that exists in the documentation", () => {
  const [, page, anchor] = /\/blob\/main\/(.+)#(.+)$/.exec(PROXY_RECIPE_URL)!;
  const headings = readFileSync(`../../${page}`, "utf-8")
    .split("\n")
    .filter((line) => line.startsWith("#"))
    .map((line) =>
      line.replace(/^#+/, "").trim().toLowerCase().replaceAll(" ", "-"),
    );
  expect(headings).toContain(anchor);
});
