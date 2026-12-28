import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api, type GapReportMeta } from "@/lib/api";
import { DEMO_GAP_DIFF } from "@/lib/demo/fixtures";
import { GapDiffPage } from "@/routes/GapDiffPage";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: { ...actual.api, listGapReports: vi.fn(), gapDiff: vi.fn() },
  };
});

function report(key: string, system_name: string | null): GapReportMeta {
  return {
    key,
    mtime_iso: "2026-12-26T12:00:00Z",
    size_bytes: 4096,
    organization: "Acme",
    system_name,
    frameworks_analyzed: ["soc2-tsc"],
    total_gaps: 7,
    critical_gaps: 0,
    coverage_percentage: 71,
  };
}

function renderWith(reports: GapReportMeta[]) {
  vi.mocked(api.listGapReports).mockResolvedValue({
    total: reports.length,
    store_dir: "/tmp/gap-store",
    reports,
  });
  render(
    <MemoryRouter>
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <GapDiffPage />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

async function compare() {
  renderWith([
    report("00000000000000aa", "Payroll"),
    report("00000000000000bb", "Web Shop"),
  ]);
  const user = userEvent.setup();
  await user.click((await screen.findAllByText("Acme, Payroll"))[0]);
  await user.click(screen.getAllByText("Acme, Web Shop")[1]);
  await user.click(screen.getByRole("button", { name: "Compare" }));
}

afterEach(cleanup);

describe("GapDiffPage", () => {
  it("tells the reports of two systems in one organization apart", async () => {
    renderWith([
      report("00000000000000aa", "Payroll"),
      report("00000000000000bb", "Web Shop"),
    ]);
    // Once to choose the report before, and once for the one after.
    expect(await screen.findAllByText("Acme, Payroll")).toHaveLength(2);
    expect(screen.getAllByText("Acme, Web Shop")).toHaveLength(2);
  });

  it.each([
    [["hipaa-security"], "does not cover hipaa-security."],
    [["hipaa-security", "soc2-tsc"], "does not cover hipaa-security, soc2-tsc."],
  ])(
    "says that a comparison without %j is not complete",
    async (missing, text) => {
      vi.mocked(api.gapDiff).mockResolvedValue({
        ...DEMO_GAP_DIFF,
        frameworks_missing_from_head: missing,
      });
      await compare();
      const alert = await screen.findByRole("alert", {
        name: "The comparison is not complete",
      });
      expect(alert).toHaveTextContent(text);
      expect(alert).toHaveTextContent("neither as open nor as closed");
      expect(
        alert.compareDocumentPosition(screen.getByText("Closed")) &
          Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
    },
  );

  it("raises no alarm when the newer report covers every framework", async () => {
    vi.mocked(api.gapDiff).mockResolvedValue(DEMO_GAP_DIFF);
    expect(DEMO_GAP_DIFF.frameworks_missing_from_head).toEqual([]);
    await compare();
    expect(await screen.findByText("Diff summary")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says how to get a second report", async () => {
    renderWith([report("00000000000000aa", null)]);
    expect(
      await screen.findByText("Need at least 2 saved reports"),
    ).toBeInTheDocument();
    expect(screen.getByText(/upload the next version/)).toBeInTheDocument();
    expect(screen.queryByText("Base (before)")).not.toBeInTheDocument();
  });
});
