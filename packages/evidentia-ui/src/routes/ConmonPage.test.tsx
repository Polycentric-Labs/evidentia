import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ConmonPage } from "@/routes/ConmonPage";
import { RELEASE_DEMO_FIXTURES } from "@/lib/demo/release-cadence-fixtures";

// Mock the API module. The ConMon screen lists cadences (read) and reaches
// REST parity with the `evidentia conmon` verbs: next/check/health (read-only
// computations), mark-completed (the one mutation), and dedup-list. We spread
// `ApiError` through from the real module so the page's `instanceof ApiError`
// error branch stays intact, and stub every method the page touches.
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    api: {
      listConmonCadences: vi.fn(),
      health: vi.fn(),
      releaseSeries: vi.fn(),
      collectReleaseCadence: vi.fn(),
      conmonNext: vi.fn(),
      conmonCheck: vi.fn(),
      conmonHealth: vi.fn(),
      conmonSeries: vi.fn(),
      conmonMarkCompleted: vi.fn(),
      conmonDedupList: vi.fn(),
    },
  };
});

// Import after the mock factory so we get the mocked reference.
import { api, ApiError } from "@/lib/api";

const listConmonCadences = vi.mocked(api.listConmonCadences);
const conmonNext = vi.mocked(api.conmonNext);
const conmonCheck = vi.mocked(api.conmonCheck);
const conmonHealth = vi.mocked(api.conmonHealth);
const conmonSeries = vi.mocked(api.conmonSeries);
const conmonMarkCompleted = vi.mocked(api.conmonMarkCompleted);
const conmonDedupList = vi.mocked(api.conmonDedupList);

/**
 * Two sample cadence maps mirroring the API's flat string→(string|null)
 * shape: a fully-populated NIST cadence and one with a null `citation` to
 * exercise the muted em-dash path.
 */
const CADENCES = [
  {
    slug: "nist-800-53-rev5-ca7",
    framework: "nist-800-53-rev5",
    activity: "continuous-monitoring",
    frequency: "monthly",
    description:
      "Re-assess a control subset every month per the ISCM strategy.",
    citation: "NIST SP 800-53 Rev 5 CA-7 (Continuous Monitoring)",
  },
  {
    slug: "org-quarterly-review",
    framework: "internal",
    activity: "security-assessment",
    frequency: "quarterly",
    description: "Internal quarterly control review.",
    citation: null,
  },
];

function renderPage() {
  // retry: false so the error path resolves on the first rejection rather
  // than waiting out React Query's default backoff.
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <ConmonPage />
    </QueryClientProvider>,
  );
}

describe("ConmonPage", () => {
  beforeEach(() => {
    listConmonCadences.mockReset();
    vi.mocked(api.health).mockReset().mockResolvedValue({
      status: "ok",
      version: "0.13.0",
      auth_configured: false,
      loopback_role: "editor" as const,
    });
    conmonNext.mockReset();
    conmonCheck.mockReset();
    conmonHealth.mockReset();
    conmonSeries.mockReset();
    conmonMarkCompleted.mockReset();
    conmonDedupList.mockReset();
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it("renders the heading and each cadence's content", async () => {
    listConmonCadences.mockResolvedValue(CADENCES);

    renderPage();

    // Heading is present immediately (synchronous render).
    expect(
      screen.getByRole("heading", { name: /continuous monitoring/i }),
    ).toBeInTheDocument();

    // Cadence titles come from the `description` key.
    expect(
      await screen.findByText(
        "Re-assess a control subset every month per the ISCM strategy.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Internal quarterly control review."),
    ).toBeInTheDocument();

    // Slugs render as code subtitles; frequency renders as a badge.
    expect(screen.getByText("nist-800-53-rev5-ca7")).toBeInTheDocument();
    expect(screen.getByText("monthly")).toBeInTheDocument();
    expect(screen.getByText("quarterly")).toBeInTheDocument();

    // The citation value renders in the definition list.
    expect(
      screen.getByText("NIST SP 800-53 Rev 5 CA-7 (Continuous Monitoring)"),
    ).toBeInTheDocument();

    // The null citation surfaces as a muted em-dash, and a humanized
    // definition-list label is present.
    expect(screen.getAllByText("—").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Citation").length).toBeGreaterThan(0);

    // The cadence cards are non-interactive (presentation only); the
    // interactive surface lives in the Actions section above them.
    const cadenceList = screen.getByLabelText("Cadences");
    expect(within(cadenceList).queryByRole("button")).toBeNull();

    // The ConMon action surface renders alongside the read-only list.
    expect(
      screen.getByRole("button", { name: /mark completed/i }),
    ).toBeInTheDocument();
  });

  it("shows the empty-state when no cadences are returned", async () => {
    listConmonCadences.mockResolvedValue([]);

    renderPage();

    expect(
      await screen.findByText(
        /no continuous-monitoring cadences are registered/i,
      ),
    ).toBeInTheDocument();
  });

  it("surfaces the error card when the request fails", async () => {
    listConmonCadences.mockRejectedValue(new Error("network down"));

    renderPage();

    await waitFor(() =>
      expect(
        screen.getByText(/could not fetch continuous-monitoring cadences/i),
      ).toBeInTheDocument(),
    );
  });

  it("computes the next-due date through conmonNext", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonNext.mockResolvedValue({
      slug: "nist-800-53-rev5-ca7",
      framework: "nist-800-53-rev5",
      activity: "continuous-monitoring",
      frequency: "monthly",
      last_completed: "2026-06-01",
      next_due: "2026-07-01",
    });

    renderPage();

    await user.type(
      screen.getByLabelText("Cadence slug", {
        selector: "#conmon-next-slug",
      }),
      "nist-800-53-rev5-ca7",
    );
    await user.type(
      screen.getByLabelText("Last completed", {
        selector: "#conmon-next-last",
      }),
      "2026-06-01",
    );
    await user.click(screen.getByRole("button", { name: /compute next due/i }));

    await waitFor(() =>
      expect(conmonNext).toHaveBeenCalledWith({
        slug: "nist-800-53-rev5-ca7",
        last_completed: "2026-06-01",
      }),
    );
    // The computed next-due date renders in the result list.
    expect(await screen.findByText("2026-07-01")).toBeInTheDocument();
  });

  it("asserts a cadence series through conmonSeries", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonSeries.mockResolvedValue({
      description:
        "One evidence artifact was collected in the window, with one gap of 14 days against an allowed 9.",
      unreadable_records: 0,
      unreadable_files: [],
      series: {
        slug: "pci-dss-11-6-1-weekly",
        frequency: "weekly",
        interval_days: 7,
        tolerance_days: 2,
        excluded_observations: 0,
        verdict: "gapped",
        window_start: "2026-01-01T00:00:00Z",
        window_end: "2026-09-01T00:00:00Z",
        observations: [
          {
            collected_at: "2026-06-01T00:00:00Z",
            lineage_id: "lineage-0123456789abcdef",
            source_system: "aws-security-hub",
            version: 3,
            newer_version_unreadable: false,
          },
        ],
        gaps: [
          {
            after: "2026-06-01T00:00:00Z",
            before: "2026-06-15T00:00:00Z",
            days: 14,
            allowed_days: 9,
            boundary: false,
          },
        ],
      },
    });

    renderPage();

    await user.type(
      screen.getByLabelText("Cadence slug", {
        selector: "#conmon-series-slug",
      }),
      "pci-dss-11-6-1-weekly",
    );
    await user.click(screen.getByRole("button", { name: /assert series/i }));

    await waitFor(() =>
      expect(conmonSeries).toHaveBeenCalledWith(
        expect.objectContaining({
          slug: "pci-dss-11-6-1-weekly",
          lookback_days: 365,
          since: undefined,
          until: undefined,
          tolerance_days: undefined,
        }),
      ),
    );

    // The verdict badge and the plain-language description both render.
    expect(await screen.findByText("gapped")).toBeInTheDocument();
    expect(
      screen.getByText(
        "One evidence artifact was collected in the window, with one gap of 14 days against an allowed 9.",
      ),
    ).toBeInTheDocument();
    // The gap row shows the actual spacing against the allowed interval.
    expect(screen.getByText("14")).toBeInTheDocument();
    expect(screen.getByText("9")).toBeInTheDocument();
    expect(
      screen.queryByText("Not everything was checked"),
    ).not.toBeInTheDocument();
  });

  it("does not show a continuous series as an all-clear when records could not be read", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonSeries.mockResolvedValue({
      description: "The verdict rests on incomplete evidence.",
      unreadable_records: 2,
      unreadable_files: ["lineage-0123/v4.json", "lineage-4567/v1.json"],
      series: {
        slug: "pci-dss-11-6-1-weekly",
        frequency: "weekly",
        interval_days: 7,
        tolerance_days: 2,
        excluded_observations: 0,
        verdict: "continuous",
        window_start: "2026-06-01T00:00:00Z",
        window_end: "2026-06-07T00:00:00Z",
        observations: [
          {
            collected_at: "2026-06-01T00:00:00Z",
            lineage_id: "lineage-0123",
            source_system: "nessus",
            version: 3,
            newer_version_unreadable: true,
          },
        ],
        gaps: [],
      },
    });

    renderPage();

    await user.type(
      screen.getByLabelText("Cadence slug", {
        selector: "#conmon-series-slug",
      }),
      "pci-dss-11-6-1-weekly",
    );
    await user.click(screen.getByRole("button", { name: /assert series/i }));

    const result = await screen.findByLabelText("Series result");
    const notice = within(result).getByRole("alert");
    expect(notice).toHaveTextContent("Not everything was checked");
    expect(notice).toHaveTextContent(
      "2 evidence records could not be read: lineage-0123/v4.json, lineage-4567/v1.json",
    );
    // "default" is the badge of an all-clear.
    const verdict = within(result).getByText("continuous");
    expect(verdict).toHaveClass("secondary");
    expect(verdict).not.toHaveClass("default");
    expect(within(result).getByText("3*")).toBeInTheDocument();
    expect(result).toHaveTextContent(
      "* not the current version, which could not be read",
    );
    expect(result).toHaveTextContent(
      "No gaps in the window by the records that could be read.",
    );
  });

  it("shows the error card when the series request fails", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonSeries.mockRejectedValue(
      new ApiError("API POST /api/conmon/series failed (404)", 404, {
        detail: { error: "unknown_cadence", slug: "does-not-exist" },
      }),
    );

    renderPage();

    await user.type(
      screen.getByLabelText("Cadence slug", {
        selector: "#conmon-series-slug",
      }),
      "does-not-exist",
    );
    await user.click(screen.getByRole("button", { name: /assert series/i }));

    await waitFor(() =>
      expect(
        screen.getByText(/could not assert cadence series/i),
      ).toBeInTheDocument(),
    );
  });

  it("records a completion through conmonMarkCompleted and refreshes the list", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonMarkCompleted.mockResolvedValue({
      slug: "nist-800-53-rev5-ca7",
      framework: "nist-800-53-rev5",
      activity: "continuous-monitoring",
      previous_last_completed: "2026-05-01",
      new_last_completed: "2026-06-01",
    });

    renderPage();

    await user.type(
      screen.getByLabelText("Cadence slug", {
        selector: "#conmon-mark-slug",
      }),
      "nist-800-53-rev5-ca7",
    );
    await user.type(
      screen.getByLabelText("Completed on", {
        selector: "#conmon-mark-when",
      }),
      "2026-06-01",
    );
    await user.click(screen.getByRole("button", { name: /mark completed/i }));

    await waitFor(() =>
      expect(conmonMarkCompleted).toHaveBeenCalledWith({
        slug: "nist-800-53-rev5-ca7",
        when: "2026-06-01",
      }),
    );
    // The cadences query is invalidated → refetched after the mutation.
    await waitFor(() => expect(listConmonCadences).toHaveBeenCalledTimes(2));
  });

  it("names the evidence that a status check could not use", async () => {
    listConmonCadences.mockResolvedValue(CADENCES);
    conmonCheck.mockResolvedValue({
      today: "2026-07-25",
      window_days: 14,
      overdue: [],
      due_soon: [],
      current: [],
      unknown_slugs: [],
      left_out_slugs: ["pci-dss-11-6-1-weekly"],
      unreadable_records: 21,
      unreadable_files: Array.from(
        { length: 21 },
        (_, i) => `record-${i}/v1.json`,
      ),
    });
    renderPage();
    await screen.findByRole("button", { name: "Check status" });

    const user = userEvent.setup();
    const [checkSwitch] = screen.getAllByRole("switch", {
      name: "Use evidence store",
    });
    await user.click(checkSwitch);
    await user.click(screen.getByRole("button", { name: "Check status" }));

    // Three zeros alone would read as "nothing is overdue".
    const notice = await screen.findByRole("alert");
    expect(notice).toHaveTextContent("Not everything was checked");
    expect(notice).toHaveTextContent("pci-dss-11-6-1-weekly");
    expect(notice).toHaveTextContent("21 evidence records could not be read");
    expect(notice).toHaveTextContent("record-19/v1.json and 1 more");
    expect(notice).not.toHaveTextContent("record-20/v1.json");
  });

  it("names the evidence that a health summary could not use", async () => {
    listConmonCadences.mockResolvedValue(CADENCES);
    conmonHealth
      .mockResolvedValueOnce({
        overall_health_score: 1,
        left_out_slugs: ["pci-dss-11-6-1-weekly"],
        unreadable_records: 1,
        unreadable_files: ["record-0/v1.json"],
      })
      .mockResolvedValueOnce({
        overall_health_score: 1,
        left_out_slugs: [],
        unreadable_records: 0,
        unreadable_files: [],
      });
    renderPage();
    const user = userEvent.setup();
    const button = await screen.findByRole("button", {
      name: "Summarize health",
    });
    const [, healthSwitch] = screen.getAllByRole("switch", {
      name: "Use evidence store",
    });
    await user.click(healthSwitch);
    await user.click(button);

    // A score of 1 alone would read as "everything is in order".
    const notice = await screen.findByRole("alert");
    expect(notice).toHaveTextContent("Not everything was checked");
    expect(notice).toHaveTextContent("pci-dss-11-6-1-weekly");
    expect(notice).toHaveTextContent("record-0/v1.json");

    await user.click(button);
    await waitFor(() =>
      expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
    );
    expect(await screen.findByLabelText("Health summary")).toHaveTextContent(
      '"unreadable_records": 0',
    );
  });

  it("checks the evidence store when the switch is on", async () => {
    listConmonCadences.mockResolvedValue(CADENCES);
    conmonCheck.mockResolvedValue({
      today: "2026-07-25",
      window_days: 14,
      overdue: [],
      due_soon: [
        {
          slug: "pci-dss-11-6-1-weekly",
          framework: "pci-dss-v4",
          activity: "change-and-tamper-detection",
          frequency: "weekly",
          last_completed: "2026-07-20",
          next_due: "2026-07-27",
          days_until_due: 2,
          state: "due_soon",
          series: "gapped",
        },
      ],
      current: [],
      unknown_slugs: [],
      unreadable_records: 0,
    });
    renderPage();
    await screen.findByRole("button", { name: "Check status" });

    const user = userEvent.setup();
    const [checkSwitch] = screen.getAllByRole("switch", {
      name: "Use evidence store",
    });
    await user.click(checkSwitch);
    await user.click(screen.getByRole("button", { name: "Check status" }));

    await waitFor(() => expect(conmonCheck).toHaveBeenCalledTimes(1));
    expect(conmonCheck).toHaveBeenCalledWith(
      expect.objectContaining({ entries: [], use_evidence_store: true }),
    );
    const verdicts = await screen.findByLabelText("Series verdicts");
    expect(verdicts).toHaveTextContent("pci-dss-11-6-1-weekly gapped");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("loads deduplicated alert entries through conmonDedupList", async () => {
    const user = userEvent.setup();
    listConmonCadences.mockResolvedValue([]);
    conmonDedupList.mockResolvedValue({
      count: 1,
      entries: [
        {
          cadence_slug: "nist-800-53-rev5-ca7",
          state: "overdue",
          last_dispatched_at: "2026-06-20T12:00:00Z",
          suppression_remaining_minutes: 90,
        },
      ],
    });

    renderPage();

    await user.click(
      screen.getByRole("button", { name: /load dedup entries/i }),
    );

    await waitFor(() => expect(conmonDedupList).toHaveBeenCalledTimes(1));
    // No slug / suppression-hours typed → both omitted from the call.
    expect(conmonDedupList).toHaveBeenCalledWith({
      slug: undefined,
      suppression_hours: undefined,
    });
    // The dedup entry renders, including its humanized field labels.
    expect(await screen.findByText("overdue")).toBeInTheDocument();
    expect(screen.getByText("Cadence Slug")).toBeInTheDocument();
  });
});

describe("ConmonPage recorded release integration", () => {
  const fixture = RELEASE_DEMO_FIXTURES.find((row) => row.id === "series-two")!;
  const health = (configured: boolean) => ({
    status: "ok",
    version: "0.13.0",
    auth_configured: configured,
    loopback_role: configured ? null : ("editor" as const),
  });
  beforeEach(async () => {
    vi.stubGlobal(
      "crypto",
      (await vi.importActual<{ webcrypto: Crypto }>("node:crypto")).webcrypto,
    );
    listConmonCadences.mockReset().mockResolvedValue([]);
    vi.mocked(api.health).mockReset().mockResolvedValue(health(true));
    vi.mocked(api.releaseSeries)
      .mockReset()
      .mockResolvedValue({
        rawJson: fixture.rawJson,
        result: JSON.parse(fixture.rawJson),
      });
    vi.mocked(api.collectReleaseCadence).mockReset();
  });
  afterEach(() => vi.unstubAllGlobals());
  function fillSeries() {
    const request = fixture.request;
    if (!("window_start" in request))
      throw new Error("Expected the recorded-series fixture");
    for (const [label, value] of Object.entries({
      "GitHub owner": request.owner,
      "GitHub repository": request.repository,
      "Release channel": request.channel,
      "Window start (UTC)": request.window_start,
      "Window end (UTC)": request.window_end,
      "Interval days": String(request.interval_days),
      "Tolerance days": String(request.tolerance_days),
    }))
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
  }
  it("keeps evaluation explicit and reads recorded releases after fresh authentication", async () => {
    const user = userEvent.setup();
    renderPage();
    const button = screen.getByRole("button", {
      name: "Evaluate release spacing",
    });
    await waitFor(() => expect(button).toBeEnabled());
    expect(api.releaseSeries).not.toHaveBeenCalled();
    expect(screen.queryByLabelText("Save release evidence locally")).toBeNull();
    fillSeries();
    const priorHealthCalls = vi.mocked(api.health).mock.calls.length;
    await user.click(button);
    await screen.findByLabelText("Accepted release result");
    expect(vi.mocked(api.health).mock.calls.length).toBe(priorHealthCalls + 1);
    expect(api.releaseSeries).toHaveBeenCalledWith(fixture.request, {
      signal: expect.any(AbortSignal),
    });
    expect(api.collectReleaseCadence).not.toHaveBeenCalled();
  });
  it("does not evaluate after authentication is revoked", async () => {
    const user = userEvent.setup();
    renderPage();
    const button = screen.getByRole("button", {
      name: "Evaluate release spacing",
    });
    await waitFor(() => expect(button).toBeEnabled());
    fillSeries();
    vi.mocked(api.health).mockResolvedValue(health(false));
    await user.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    expect(api.releaseSeries).not.toHaveBeenCalled();
    expect(api.collectReleaseCadence).not.toHaveBeenCalled();
  });
  it("keeps recorded-release evaluation disabled without authentication", async () => {
    vi.mocked(api.health).mockResolvedValue(health(false));
    renderPage();
    await waitFor(() => expect(api.health).toHaveBeenCalled());
    expect(
      screen.getByRole("button", { name: "Evaluate release spacing" }),
    ).toBeDisabled();
    expect(api.releaseSeries).not.toHaveBeenCalled();
  });
});
