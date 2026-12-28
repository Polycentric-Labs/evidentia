import { afterEach, expect, it, vi } from "vitest";

import { api } from "@/lib/api";

import { DEMO_ENTRA_M365_PARTIAL } from "@/lib/demo/fixtures";

afterEach(() => vi.unstubAllGlobals());

it("preserves sub-microsecond source timestamps across JSON fetch parsing", async () => {
  const value = structuredClone(DEMO_ENTRA_M365_PARTIAL);
  const exact = "2026-09-09T23:59:59.12345678901234567890123456789Z";
  value.capabilities[2].observed_first = exact;
  value.capabilities[2].observed_last = exact;
  value.findings[0].raw_data = { source: { createdDateTime: exact } };
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify(value), { status: 200 })),
  );
  expect(
    (await api.collectEntraM365({ tenant_label: "synthetic-review" })).result,
  ).toEqual(value);
});

const answer = (body: BodyInit, status = 200) =>
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(new Response(body, { status })),
  );
const collect = () => api.collectEntraM365({ tenant_label: "synthetic-review" });

it("keeps the exact text of the answer beside the parsed result", async () => {
  // Spacing, a \u escape and 1.0 all disappear when an object is written again.
  const rawJson = JSON.stringify(DEMO_ENTRA_M365_PARTIAL).replace(
    "{",
    '{\r\n  "extra": [1.0, "\\u00e9"], ',
  );
  answer(rawJson);
  const received = await collect();
  expect(received.rawJson).toBe(rawJson);
  expect(received.result).toMatchObject(DEMO_ENTRA_M365_PARTIAL);
});

it.each([
  ["is not UTF-8", new Uint8Array([0x22, 0xff, 0x22])],
  ["is not JSON", "{"],
  ["is not a result", '{"status":"complete"}'],
  ["is null", "null"],
])("refuses an answer that %s", async (_name, body) => {
  answer(body);
  await expect(collect()).rejects.toThrow(
    "The server's answer is not a readable Entra/M365 result.",
  );
});

it("still reports a refusal with its payload", async () => {
  answer('{"detail":"no"}', 422);
  await expect(collect()).rejects.toMatchObject({
    status: 422,
    payload: { detail: "no" },
  });
});
