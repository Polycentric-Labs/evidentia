import { afterEach, expect, it, vi } from "vitest";

import { api } from "@/lib/api";

afterEach(() => vi.unstubAllGlobals());

const RUN = { findings: [], manifest: { is_complete: false } };
const BODY = { max_findings: 5 };

it.each([
  ["aws", () => api.collectAws(BODY)],
  ["github", () => api.collectGithub(BODY)],
  ["okta", () => api.collectOkta(BODY)],
  ["google-workspace", () => api.collectGoogleWorkspace(BODY)],
  ["sql/postgres", () => api.collectSql("postgres", BODY)],
  ["sql/mysql", () => api.collectSql("mysql", BODY)],
  ["sql/mssql", () => api.collectSql("mssql", BODY)],
  ["sql/oracle", () => api.collectSql("oracle", BODY)],
  ["sql/sqlite", () => api.collectSql("sqlite", BODY)],
  ["databricks", () => api.collectDatabricks(BODY)],
  ["snowflake", () => api.collectSnowflake(BODY)],
  ["vanta", () => api.collectVanta(BODY)],
  ["drata", () => api.collectDrata(BODY)],
  ["bitsight", () => api.collectBitsight(BODY)],
  ["securityscorecard", () => api.collectSecurityscorecard(BODY)],
])("asks %s for the run record with the findings", async (route, collect) => {
  const fetchMock = vi.fn().mockResolvedValue(Response.json(RUN));
  vi.stubGlobal("fetch", fetchMock);
  expect(await collect()).toEqual(RUN);
  const [url, init] = fetchMock.mock.calls[0];
  expect(String(url)).toBe(
    `/api/collectors/${route}/collect?include_manifest=true`,
  );
  expect(init.method).toBe("POST");
  expect(JSON.parse(init.body)).toEqual(BODY);
});
