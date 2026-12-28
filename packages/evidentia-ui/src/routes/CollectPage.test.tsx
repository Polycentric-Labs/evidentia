import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api, ApiError } from "@/lib/api";
import {
  incidentDemoCases,
  incidentDemoResponse,
} from "@/lib/demo/incident-clock-fixtures";
import type {
  CollectionManifest,
  CollectResponse,
  EntraM365CollectResult,
  GreenboneCollectResponse,
  NessusCollectResponse,
  SecurityFinding,
} from "@/lib/api";
import { CollectPage } from "@/routes/CollectPage";
import { RELEASE_DEMO_FIXTURES } from "@/lib/demo/release-cadence-fixtures";
import { scapDemoSource, scapDemoResponse } from "@/lib/demo/scap-fixtures";
import {
  DEMO_ENTRA_M365_PARTIAL,
  DEMO_ENTRA_M365_UNAVAILABLE,
} from "@/lib/demo/fixtures";

// Mock the typed API client. Keep the real `ApiError` export intact so the
// page's `error instanceof ApiError` narrowing still behaves. `api.health` MUST
// be mocked — the §4(c) auth-gate reads it.
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      health: vi.fn(),
      collectAws: vi.fn(),
      collectGithub: vi.fn(),
      collectOkta: vi.fn(),
      collectGoogleWorkspace: vi.fn(),
      collectSql: vi.fn(),
      collectDatabricks: vi.fn(),
      collectSnowflake: vi.fn(),
      collectVanta: vi.fn(),
      collectDrata: vi.fn(),
      collectBitsight: vi.fn(),
      collectSecurityscorecard: vi.fn(),
      collectOcsf: vi.fn(),
      collectNessus: vi.fn(),
      collectGreenbone: vi.fn(),
      collectEntraM365: vi.fn(),
      collectIncidentClock: vi.fn(),
      collectScap: vi.fn(),
      collectReleaseCadence: vi.fn(),
      releaseSeries: vi.fn(),
      collectConvert: vi.fn(),
      collectorsStatus: vi.fn(),
    },
  };
});

const healthMock = vi.mocked(api.health);
const collectAwsMock = vi.mocked(api.collectAws);
const collectGithubMock = vi.mocked(api.collectGithub);
const collectOktaMock = vi.mocked(api.collectOkta);
const collectSnowflakeMock = vi.mocked(api.collectSnowflake);
const collectGoogleWorkspaceMock = vi.mocked(api.collectGoogleWorkspace);
const collectOcsfMock = vi.mocked(api.collectOcsf);
const collectNessusMock = vi.mocked(api.collectNessus);
const collectGreenboneMock = vi.mocked(api.collectGreenbone);
const collectEntraMock = vi.mocked(api.collectEntraM365);
const received = (result: EntraM365CollectResult) => ({
  result: structuredClone(result),
  rawJson: JSON.stringify(result),
});
const collectConvertMock = vi.mocked(api.collectConvert);
const collectorsStatusMock = vi.mocked(api.collectorsStatus);

const FINDING: SecurityFinding = {
  id: "f-1",
  title: "Public S3 bucket",
  description: "Bucket allows public read.",
  severity: "high",
  source_system: "aws-security-hub",
  compliance_status: "fail",
  status: "active",
};

const NESSUS_RESULT: NessusCollectResponse = {
  findings: [FINDING],
  manifest: {
    run_id: "01J0000000000000000000TEST",
    collector_id: "nessus-file",
    collector_version: "0.13.0",
    collection_started_at: "2026-09-01T10:22:31Z",
    collection_finished_at: "2026-09-01T10:22:31Z",
    source_system_ids: ["test-scan"],
    filters_applied: {},
    coverage_counts: [],
    total_findings: 1,
    is_complete: true,
    incomplete_reason: null,
    empty_categories: [],
    warnings: [],
    errors: [],
    evidentia_version: "0.13.0",
  },
  evidence: {
    lineage_id: "00000000-0000-0000-0000-000000000000",
    saved: true,
    collected_at: "2026-09-01T10:22:31Z",
  },
};

const GREENBONE_RESULT: GreenboneCollectResponse = {
  findings: [FINDING],
  manifest: {
    run_id: "01J0000000000000000000TES2",
    collector_id: "greenbone-file",
    collector_version: "0.13.0",
    collection_started_at: "2026-09-01T10:22:31Z",
    collection_finished_at: "2026-09-01T10:22:31Z",
    source_system_ids: ["test-report"],
    filters_applied: {},
    coverage_counts: [],
    total_findings: 1,
    is_complete: true,
    incomplete_reason: null,
    empty_categories: [],
    warnings: [],
    errors: [],
    evidentia_version: "0.13.0",
  },
  evidence: {
    lineage_id: "00000000-0000-0000-0000-000000000001",
    saved: true,
    collected_at: "2026-09-01T10:22:31Z",
  },
};

/** What a collector answers: its findings and its run record. */
const run = (
  findings: SecurityFinding[],
  changes: Partial<CollectionManifest> = {},
): CollectResponse => ({
  findings,
  manifest: {
    ...NESSUS_RESULT.manifest,
    total_findings: findings.length,
    ...changes,
  },
});

/** Choose a collector, fill in its form and confirm. */
async function runCollector(
  user: ReturnType<typeof userEvent.setup>,
  name: string,
  fields: Record<string, string> = {},
) {
  await waitFor(() =>
    expect(
      screen.getByText(/running hits an external api/i),
    ).toBeInTheDocument(),
  );
  const picker = screen.getByRole("radiogroup", { name: "Collector" });
  await user.click(within(picker).getByRole("radio", { name }));
  for (const [label, value] of Object.entries(fields)) {
    await user.clear(screen.getByLabelText(label));
    await user.type(screen.getByLabelText(label), value);
  }
  await user.click(screen.getByRole("button", { name: /run collector/i }));
  await user.click(await screen.findByRole("button", { name: /^confirm/i }));
}

function healthValue(authConfigured: boolean) {
  return {
    status: "ok",
    version: "0.10.12",
    auth_configured: authConfigured,
    loopback_role: authConfigured ? null : ("editor" as const),
  };
}

function renderWithClient(ui: ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>{ui}</QueryClientProvider>,
  );
}

describe("CollectPage", () => {
  beforeEach(() => {
    healthMock.mockReset();
    collectAwsMock.mockReset();
    collectGithubMock.mockReset();
    collectOktaMock.mockReset();
    collectSnowflakeMock.mockReset();
    collectGoogleWorkspaceMock.mockReset();
    collectOcsfMock.mockReset();
    collectNessusMock.mockReset();
    collectGreenboneMock.mockReset();
    collectConvertMock.mockReset();
    collectorsStatusMock.mockReset();
    // Default: collectors-status query resolves to an empty object so the
    // Status tab (rendered lazily) never rejects in unrelated tests.
    collectorsStatusMock.mockResolvedValue({});
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it("renders the heading", async () => {
    healthMock.mockResolvedValue(healthValue(true));

    renderWithClient(<CollectPage />);

    expect(
      screen.getByRole("heading", { level: 1, name: "Collect" }),
    ).toBeInTheDocument();
  });

  it("disables the Run button and shows the gate note when auth is not configured", async () => {
    healthMock.mockResolvedValue(healthValue(false));

    renderWithClient(<CollectPage />);

    // The §4(c) note renders.
    expect(
      await screen.findByText(/collectors make credentialed external calls/i),
    ).toBeInTheDocument();

    // The credentialed Run button is disabled.
    const runButton = screen.getByRole("button", { name: /run collector/i });
    expect(runButton).toBeDisabled();
  });

  it("runs the matching collect* method when authed (GitHub)", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectGithubMock.mockResolvedValue(run([FINDING]));

    renderWithClient(<CollectPage />);

    // Wait until the auth query resolves and the Run button enables.
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: /run collector/i }),
      ).toBeEnabled(),
    );

    // Default selected collector is the first (AWS). Switch to GitHub.
    const picker = screen.getByRole("radiogroup", { name: "Collector" });
    await user.click(within(picker).getByRole("radio", { name: "GitHub" }));

    await user.type(screen.getByLabelText("Repository"), "octocat/hello");

    // Run -> confirmation step -> confirm.
    await user.click(screen.getByRole("button", { name: /run collector/i }));
    await user.click(
      await screen.findByRole("button", { name: /confirm — run collector/i }),
    );

    await waitFor(() => expect(collectGithubMock).toHaveBeenCalledTimes(1));
    expect(collectGithubMock).toHaveBeenCalledWith({ repo: "octocat/hello" });

    // The returned finding renders.
    expect(await screen.findByText("Public S3 bucket")).toBeInTheDocument();
    expect(screen.getByText(/1 finding returned/i)).toBeInTheDocument();
  });

  it("runs the matching collect* method when authed (Google Workspace)", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectGoogleWorkspaceMock.mockResolvedValue(run([FINDING]));

    renderWithClient(<CollectPage />);

    // Wait until the auth query resolves and the Run button enables.
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: /run collector/i }),
      ).toBeEnabled(),
    );

    // Default selected collector is the first (AWS). Switch to Google Workspace.
    const picker = screen.getByRole("radiogroup", { name: "Collector" });
    await user.click(
      within(picker).getByRole("radio", { name: "Google Workspace" }),
    );

    // The Customer field is not required; fill it anyway so the request
    // body assertion below is meaningful.
    await user.type(screen.getByLabelText("Customer"), "my_customer");

    // Run -> confirmation step -> confirm.
    await user.click(screen.getByRole("button", { name: /run collector/i }));
    await user.click(await screen.findByRole("button", { name: /^confirm/i }));

    await waitFor(() =>
      expect(collectGoogleWorkspaceMock).toHaveBeenCalledTimes(1),
    );
    expect(collectGoogleWorkspaceMock).toHaveBeenCalledWith({
      customer: "my_customer",
    });

    // The returned finding renders.
    expect(await screen.findByText("Public S3 bucket")).toBeInTheDocument();
    expect(screen.getByText(/1 finding returned/i)).toBeInTheDocument();
  });

  it("does not pass an incomplete run without findings off as a clean one", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    const reason =
      "aws-security-hub: stopped at max_findings=1, the source has more";
    collectAwsMock.mockResolvedValue(
      run([], {
        is_complete: false,
        incomplete_reason: reason,
        truncated: true,
        truncated_by: ["max_findings"],
        warnings: ["aws-config: slowed down"],
        validation: { basis: "fixture" },
      }),
    );
    renderWithClient(<CollectPage />);
    await runCollector(user, "AWS", { "Findings limit (max_findings)": "1" });
    expect(collectAwsMock).toHaveBeenCalledExactlyOnceWith({ max_findings: 1 });

    const alert = await screen.findByRole("alert", { name: "Incomplete run" });
    expect(alert).toHaveTextContent(reason);
    expect(screen.getByText("aws-config: slowed down")).toBeInTheDocument();
    expect(
      screen.getByText(/only been checked against recorded answers/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("The collector ran but returned no findings."),
    ).not.toBeInTheDocument();
    const empty = screen.getByText(
      /returned no findings, but it did not read everything/,
    );
    // The run comes first, the findings after it.
    expect(
      alert.compareDocumentPosition(empty) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Raise max_findings" }));
    expect(screen.getByLabelText("Findings limit (max_findings)")).toHaveFocus();
  });

  it("keeps the plain sentence for a complete run without findings", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectAwsMock.mockResolvedValue(run([]));
    renderWithClient(<CollectPage />);
    await runCollector(user, "AWS");
    expect(collectAwsMock).toHaveBeenCalledExactlyOnceWith({});
    expect(
      await screen.findByText("The collector ran but returned no findings."),
    ).toBeInTheDocument();
    expect(screen.getByText("Complete run")).toBeInTheDocument();
  });

  it("sends the limits of the Okta and Snowflake forms as numbers", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectOktaMock.mockResolvedValue(run([FINDING]));
    collectSnowflakeMock.mockResolvedValue(run([FINDING]));
    renderWithClient(<CollectPage />);
    await runCollector(user, "Okta", {
      "Org URL": "https://org.example",
      "Limit on users whose MFA factors are checked (max_mfa_users)": "50",
    });
    await waitFor(() =>
      expect(collectOktaMock).toHaveBeenCalledExactlyOnceWith({
        org_url: "https://org.example",
        max_mfa_users: 50,
      }),
    );
    await runCollector(user, "Snowflake", {
      Account: "acme",
      User: "AUDIT",
      "Login history limit (login_history_max_rows)": "100000",
    });
    await waitFor(() =>
      expect(collectSnowflakeMock).toHaveBeenCalledExactlyOnceWith({
        account: "acme",
        user: "AUDIT",
        login_history_max_rows: 100000,
      }),
    );
  });

  it("refuses a limit that the server would refuse", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    renderWithClient(<CollectPage />);
    const limit = screen.getByLabelText("Findings limit (max_findings)");
    for (const [value, valid] of [
      ["0", false],
      ["1", true],
      ["1.5", false],
      ["100000", true],
      ["100001", false],
    ] as const) {
      await user.clear(limit);
      await user.type(limit, value);
      expect([value, (limit as HTMLInputElement).validity.valid]).toEqual([
        value,
        valid,
      ]);
    }
  });

  it.each([
    ["Nessus", /nessus scan/i, "Nessus XML", /ingest nessus/i],
    ["Greenbone", /greenbone report/i, "Greenbone XML", /ingest greenbone/i],
  ])(
    "says why a %s import is incomplete",
    async (_name, tab, field, button) => {
      const user = userEvent.setup();
      healthMock.mockResolvedValue(healthValue(false));
      const cut = {
        is_complete: false,
        incomplete_reason: "results: read 10 of 40, stopped at rows=10",
        truncated: true,
        truncated_by: ["rows"],
        warnings: ["1 description shortened"],
      };
      collectNessusMock.mockResolvedValue({
        ...NESSUS_RESULT,
        manifest: { ...NESSUS_RESULT.manifest, ...cut },
        findings: [],
      });
      collectGreenboneMock.mockResolvedValue({
        ...GREENBONE_RESULT,
        manifest: { ...GREENBONE_RESULT.manifest, ...cut },
        findings: [],
      });
      renderWithClient(<CollectPage />);
      await user.click(screen.getByRole("tab", { name: tab }));
      fireEvent.change(await screen.findByLabelText(field), {
        target: { value: "<report/>" },
      });
      await user.click(screen.getByRole("button", { name: button }));
      expect(
        await screen.findByRole("alert", { name: "Incomplete run" }),
      ).toHaveTextContent(cut.incomplete_reason);
      expect(screen.getByText("1 description shortened")).toBeInTheDocument();
      // `rows` belongs to the report that was uploaded. No field here raises it.
      expect(screen.queryByRole("button", { name: /raise/i })).toBeNull();
      expect(
        screen.queryByText("The collector ran but returned no findings."),
      ).not.toBeInTheDocument();

    },
  );

  it("shows which setting allows a host that the server refused", async () => {
    const user = userEvent.setup();
    const setting = "EVIDENTIA_COLLECTOR_ALLOWED_HOSTS";
    const message = `The vanta integration must not connect to vanta.example.com. The operator of this server allows a host with the environment variable ${setting}, for example ${setting}=vanta=vanta.example.com`;
    healthMock.mockResolvedValue(healthValue(true));
    vi.mocked(api.collectVanta).mockRejectedValue(
      new ApiError(message, 403, {
        detail: {
          error: "not_allowed_by_operator",
          field: "base_url",
          setting,
          example: "vanta=vanta.example.com",
          message,
        },
      }),
    );

    renderWithClient(<CollectPage />);
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: /run collector/i }),
      ).toBeEnabled(),
    );
    const picker = screen.getByRole("radiogroup", { name: "Collector" });
    await user.click(within(picker).getByRole("radio", { name: "Vanta" }));
    await user.type(
      screen.getByLabelText("Base URL"),
      "https://vanta.example.com",
    );
    await user.click(screen.getByRole("button", { name: /run collector/i }));
    await user.click(await screen.findByRole("button", { name: /^confirm/i }));

    // The sentence of the server, not the JSON around it.
    expect(await screen.findByText(message)).toBeInTheDocument();
  });

  it("defaults the OCSF block_private_ips guard ON", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));

    renderWithClient(<CollectPage />);

    // Move to the OCSF tab.
    await user.click(screen.getByRole("tab", { name: /ocsf ingest/i }));
    // Switch to URL mode so the guard checkbox is visible.
    const modeGroup = await screen.findByRole("radiogroup", {
      name: "OCSF input mode",
    });
    await user.click(within(modeGroup).getByRole("radio", { name: "URL" }));

    const checkbox = (await screen.findByLabelText(
      /block private ips/i,
    )) as HTMLInputElement;
    expect(checkbox).toBeChecked();
  });

  it("submits OCSF inline content with block_private_ips defaulted ON for URL mode", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectOcsfMock.mockResolvedValue([FINDING]);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /ocsf ingest/i }));

    // Inline-content mode (the default) is local-only — submit a JSON array.
    const textarea = await screen.findByLabelText("OCSF JSON");
    fireEvent.change(textarea, {
      target: { value: '[{ "class_uid": 2003 }]' },
    });

    await user.click(screen.getByRole("button", { name: /ingest ocsf/i }));

    await waitFor(() => expect(collectOcsfMock).toHaveBeenCalledTimes(1));
    expect(collectOcsfMock).toHaveBeenCalledWith({
      content: [{ class_uid: 2003 }],
    });
  });

  it("submits Nessus scan content and renders the result (local, not auth-gated)", async () => {
    const user = userEvent.setup();
    // Auth OFF. Nessus ingest is local-only (text upload, no path/URL) and
    // must stay enabled just like Convert and OCSF inline content.
    healthMock.mockResolvedValue(healthValue(false));
    collectNessusMock.mockResolvedValue(NESSUS_RESULT);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /nessus scan/i }));

    const textarea = await screen.findByLabelText("Nessus XML");
    fireEvent.change(textarea, {
      target: { value: "<NessusClientData_v2></NessusClientData_v2>" },
    });
    await user.type(
      screen.getByLabelText("Cadence slug (optional)"),
      "fedramp-conmon-scans",
    );

    const ingestButton = screen.getByRole("button", {
      name: /ingest nessus scan/i,
    });
    expect(ingestButton).toBeEnabled();
    await user.click(ingestButton);

    await waitFor(() => expect(collectNessusMock).toHaveBeenCalledTimes(1));
    expect(collectNessusMock).toHaveBeenCalledWith({
      content: "<NessusClientData_v2></NessusClientData_v2>",
      save_evidence: true,
      cadence_slug: "fedramp-conmon-scans",
    });

    expect(await screen.findByText("Public S3 bucket")).toBeInTheDocument();
    expect(
      screen.getByRole("status", { name: "Complete run" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/evidence saved/i)).toBeInTheDocument();
  });

  it("omits cadence_slug and flips save_evidence off from the Nessus tab", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectNessusMock.mockResolvedValue(NESSUS_RESULT);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /nessus scan/i }));

    const textarea = await screen.findByLabelText("Nessus XML");
    fireEvent.change(textarea, {
      target: { value: "<NessusClientData_v2></NessusClientData_v2>" },
    });
    await user.click(screen.getByLabelText(/save the scan-report evidence/i));

    await user.click(
      screen.getByRole("button", { name: /ingest nessus scan/i }),
    );

    await waitFor(() => expect(collectNessusMock).toHaveBeenCalledTimes(1));
    expect(collectNessusMock).toHaveBeenCalledWith({
      content: "<NessusClientData_v2></NessusClientData_v2>",
      save_evidence: false,
    });
  });

  it("submits Greenbone report content and renders the result (local, not auth-gated)", async () => {
    const user = userEvent.setup();
    // Auth OFF: Greenbone ingest is local-only (text upload, no path/URL)
    // and must stay enabled just like Convert, OCSF inline content, and Nessus.
    healthMock.mockResolvedValue(healthValue(false));
    collectGreenboneMock.mockResolvedValue(GREENBONE_RESULT);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /greenbone report/i }));

    const textarea = await screen.findByLabelText("Greenbone XML");
    fireEvent.change(textarea, {
      target: { value: "<report></report>" },
    });
    await user.type(
      screen.getByLabelText("Cadence slug (optional)"),
      "fedramp-conmon-scans",
    );

    const ingestButton = screen.getByRole("button", {
      name: /ingest greenbone scan/i,
    });
    expect(ingestButton).toBeEnabled();
    await user.click(ingestButton);

    await waitFor(() => expect(collectGreenboneMock).toHaveBeenCalledTimes(1));
    expect(collectGreenboneMock).toHaveBeenCalledWith({
      content: "<report></report>",
      save_evidence: true,
      cadence_slug: "fedramp-conmon-scans",
    });

    expect(await screen.findByText("Public S3 bucket")).toBeInTheDocument();
    expect(
      screen.getByRole("status", { name: "Complete run" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/evidence saved/i)).toBeInTheDocument();
  });

  it("omits cadence_slug and flips save_evidence off from the Greenbone tab", async () => {
    const user = userEvent.setup();
    healthMock.mockResolvedValue(healthValue(true));
    collectGreenboneMock.mockResolvedValue(GREENBONE_RESULT);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /greenbone report/i }));

    const textarea = await screen.findByLabelText("Greenbone XML");
    fireEvent.change(textarea, {
      target: { value: "<report></report>" },
    });
    await user.click(screen.getByLabelText(/save the scan-report evidence/i));

    await user.click(
      screen.getByRole("button", { name: /ingest greenbone scan/i }),
    );

    await waitFor(() => expect(collectGreenboneMock).toHaveBeenCalledTimes(1));
    expect(collectGreenboneMock).toHaveBeenCalledWith({
      content: "<report></report>",
      save_evidence: false,
    });
  });

  it("calls collectConvert from the Convert tab (local, not auth-gated)", async () => {
    const user = userEvent.setup();
    // Auth OFF — Convert is local-only and must stay enabled.
    healthMock.mockResolvedValue(healthValue(false));
    collectConvertMock.mockResolvedValue([{ class_uid: 2003 }]);

    renderWithClient(<CollectPage />);

    await user.click(screen.getByRole("tab", { name: /convert/i }));

    const textarea = await screen.findByLabelText("Findings JSON");
    fireEvent.change(textarea, {
      target: { value: '[{ "title": "x", "severity": "low" }]' },
    });

    const convertButton = screen.getByRole("button", { name: /^convert$/i });
    expect(convertButton).toBeEnabled();
    await user.click(convertButton);

    await waitFor(() => expect(collectConvertMock).toHaveBeenCalledTimes(1));
    expect(collectConvertMock).toHaveBeenCalledWith({
      content: [{ title: "x", severity: "low" }],
      to_format: "ocsf",
    });
  });
});

describe("Entra/M365 collection boundary", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    collectorsStatusMock.mockResolvedValue({});
  });

  it("exposes the nine bounded capabilities without credential inputs", async () => {
    healthMock.mockResolvedValue(healthValue(true));
    renderWithClient(<CollectPage />);
    await userEvent.click(screen.getByRole("tab", { name: "Entra/M365" }));
    expect(screen.getByLabelText("Tenant label")).toBeInTheDocument();
    for (const name of [
      "Conditional Access",
      "Authentication registration",
      "Sign-ins",
      "Directory roles",
      "Managed devices",
      "Retention labels",
      "DLP export",
      "Defender alerts",
      "Defender incidents",
    ]) {
      expect(screen.getByRole("checkbox", { name })).toBeChecked();
    }
    expect(
      screen.queryByLabelText(
        /access token|credential file|token environment/i,
      ),
    ).not.toBeInTheDocument();
  });

  it("disables Graph collection without API authentication", async () => {
    healthMock.mockResolvedValue(healthValue(false));
    renderWithClient(<CollectPage />);
    await userEvent.click(screen.getByRole("tab", { name: "Entra/M365" }));
    await userEvent.type(screen.getByLabelText("Tenant label"), "fixture");
    expect(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    ).toBeDisabled();
  });

  it("does not authorize Graph collection from stale successful health", async () => {
    healthMock.mockRejectedValue(new Error("Synthetic health failure"));
    const client = new QueryClient({
      defaultOptions: {
        queries: { retry: false },
        mutations: { retry: false },
      },
    });
    client.setQueryData(["health"], healthValue(true), {
      updatedAt: Date.now() - 60_000,
    });
    render(
      <QueryClientProvider client={client}>
        <CollectPage />
      </QueryClientProvider>,
    );
    await userEvent.click(screen.getByRole("tab", { name: "Entra/M365" }));
    await userEvent.type(screen.getByLabelText("Tenant label"), "fixture");
    await waitFor(() => expect(healthMock).toHaveBeenCalled());
    expect(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    ).toBeDisabled();
  });
});

describe("Entra/M365 full result flow", () => {
  beforeEach(() => {
    healthMock.mockReset();
    collectEntraMock.mockReset();
    healthMock.mockResolvedValue(healthValue(true));
    collectEntraMock.mockResolvedValue(received(DEMO_ENTRA_M365_PARTIAL));
  });

  async function openForm() {
    renderWithClient(<CollectPage />);
    await userEvent.click(screen.getByRole("tab", { name: "Entra/M365" }));
    await userEvent.type(screen.getByLabelText("Tenant label"), "fixture");
  }

  async function onlyDlp() {
    for (const checkbox of screen.getAllByRole("checkbox")) {
      if (checkbox !== screen.getByRole("checkbox", { name: "DLP export" })) {
        await userEvent.click(checkbox);
      }
    }
  }

  function syntheticFile(
    bytes: Uint8Array<ArrayBuffer>,
    name = "synthetic.json",
  ) {
    const file = new File([bytes], name, { type: "application/json" });
    const read = vi.fn().mockResolvedValue(bytes.buffer);
    Object.defineProperty(file, "arrayBuffer", { value: read });
    return { file, read };
  }

  it("keeps all nine states and diagnostics visible when there are no findings", async () => {
    healthMock.mockResolvedValue(healthValue(false));
    collectEntraMock.mockResolvedValue(received(DEMO_ENTRA_M365_UNAVAILABLE));
    await openForm();
    await onlyDlp();
    await userEvent.click(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    );
    expect(
      await screen.findByText("Collection incomplete: unavailable"),
    ).toBeInTheDocument();
    const region = screen.getByLabelText("Entra/M365 result");
    expect(within(region).getAllByLabelText(/capability result$/)).toHaveLength(
      9,
    );
    expect(
      within(region).getAllByText(/permission_denied/).length,
    ).toBeGreaterThan(0);
    expect(
      within(region).getByText(/Full surface complete: no/),
    ).toBeInTheDocument();
    expect(collectEntraMock).toHaveBeenCalledWith(
      {
        tenant_label: "fixture",
        capabilities: ["dlp-export"],
        lookback_days: 30,
        max_items: 10000,
        max_pages: 100,
      },
      "partial",
    );
  });

  it("refreshes authentication immediately before Graph collection", async () => {
    await openForm();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect Entra/M365" }),
      ).toBeEnabled(),
    );
    healthMock.mockResolvedValue(healthValue(false));
    await userEvent.click(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    );
    expect(
      await screen.findByText(
        /Graph collection requires current API authentication/,
      ),
    ).toBeInTheDocument();
    expect(collectEntraMock).not.toHaveBeenCalled();
    expect(healthMock.mock.calls.length).toBeGreaterThan(1);
  });

  it("sends only bounded options and renders source text without HTML execution", async () => {
    const result = structuredClone(DEMO_ENTRA_M365_PARTIAL);
    const marker = '<img src="synthetic" onerror="window.sourceExecuted=true">';
    result.findings[0].description = marker;
    collectEntraMock.mockResolvedValue(received(result));
    await openForm();
    await userEvent.clear(screen.getByLabelText("Lookback days"));
    await userEvent.type(screen.getByLabelText("Lookback days"), "7");
    await userEvent.click(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    );
    expect(
      await screen.findByText("Collection incomplete: partial"),
    ).toBeInTheDocument();
    const region = screen.getByLabelText("Entra/M365 result");
    expect(within(region).getByText(marker)).toBeInTheDocument();
    expect(region.querySelector("img")).toBeNull();
    const request = collectEntraMock.mock.calls[0][0];
    expect(request.lookback_days).toBe(7);
    expect(request.capabilities).toHaveLength(9);
    expect(Object.keys(request).sort()).toEqual([
      "capabilities",
      "lookback_days",
      "max_items",
      "max_pages",
      "tenant_label",
    ]);
  });

  it("accepts a bounded local upload and omits it after the capability is deselected", async () => {
    await openForm();
    const { file } = syntheticFile(
      new TextEncoder().encode('{"schema_version":1}'),
    );
    await userEvent.upload(screen.getByLabelText("DLP JSON export"), file);
    await waitFor(() =>
      expect(screen.getByLabelText("DLP export format")).toBeEnabled(),
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    );
    await waitFor(() => expect(collectEntraMock).toHaveBeenCalledTimes(1));
    expect(collectEntraMock.mock.calls[0][0].dlp_content).toBe(
      '{"schema_version":1}',
    );
    expect(collectEntraMock.mock.calls[0][0].dlp_format).toBe(
      "evidentia-dlp-v1",
    );
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect Entra/M365" }),
      ).toBeEnabled(),
    );
    await userEvent.click(screen.getByRole("checkbox", { name: "DLP export" }));
    await userEvent.click(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    );
    await waitFor(() => expect(collectEntraMock).toHaveBeenCalledTimes(2));
    expect(collectEntraMock.mock.calls[1][0]).not.toHaveProperty("dlp_content");
    expect(collectEntraMock.mock.calls[1][0]).not.toHaveProperty("dlp_format");
  });

  it("refuses an oversized file before reading or posting it", async () => {
    await openForm();
    const { file, read } = syntheticFile(new Uint8Array(4_194_305));
    await userEvent.upload(screen.getByLabelText("DLP JSON export"), file);
    expect(
      await screen.findByText(/DLP export exceeds the 4 MiB/),
    ).toBeInTheDocument();
    expect(read).not.toHaveBeenCalled();
    expect(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    ).toBeDisabled();
    expect(collectEntraMock).not.toHaveBeenCalled();
  });

  it("rejects invalid UTF-8 and refuses an empty selection", async () => {
    await openForm();
    const { file } = syntheticFile(new Uint8Array([255]));
    await userEvent.upload(screen.getByLabelText("DLP JSON export"), file);
    expect(
      await screen.findByText(/export must be valid UTF-8 JSON/),
    ).toBeInTheDocument();
    for (const checkbox of screen.getAllByRole("checkbox"))
      await userEvent.click(checkbox);
    expect(
      screen.getByRole("button", { name: "Collect Entra/M365" }),
    ).toBeDisabled();
    expect(collectEntraMock).not.toHaveBeenCalled();
  });
});

describe("Incident clock collection tab", () => {
  beforeEach(() => {
    healthMock.mockReset();
    healthMock.mockResolvedValue(healthValue(true));
    vi.mocked(api.collectIncidentClock).mockReset();
  });
  async function openIncident() {
    renderWithClient(<CollectPage />);
    await userEvent.click(screen.getByRole("tab", { name: "Incident clock" }));
    const sample = incidentDemoCases("servicenow")[0];
    for (const [label, value] of [
      ["Authorized profile alias", sample.request.profile_alias],
      ["Workflow clock alias", sample.request.clock_alias],
      ["ServiceNow record sys_id", sample.request.record_id],
    ])
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect incident clock" }),
      ).toBeEnabled(),
    );
    return incidentDemoResponse(sample.request, sample.name);
  }
  it("refreshes health before collection and keeps the result during that refresh", async () => {
    const response = await openIncident();
    vi.mocked(api.collectIncidentClock).mockResolvedValue(response);
    await userEvent.click(
      screen.getByRole("button", { name: "Collect incident clock" }),
    );
    expect(
      await screen.findByRole("region", { name: "Incident clock result" }),
    ).toBeInTheDocument();
    expect(api.collectIncidentClock).toHaveBeenCalledExactlyOnceWith(
      response.result.request,
      "",
    );
    expect(healthMock.mock.calls.length).toBeGreaterThan(1);
  });
  it("a fresh negative health response prevents collection", async () => {
    await openIncident();
    healthMock.mockResolvedValue(healthValue(false));
    await userEvent.click(
      screen.getByRole("button", { name: "Collect incident clock" }),
    );
    expect(
      await screen.findByText(
        "API read authentication is required before collection.",
      ),
    ).toBeInTheDocument();
    expect(api.collectIncidentClock).not.toHaveBeenCalled();
  });
});

describe("SCAP collection tab", () => {
  beforeEach(() => {
    healthMock.mockReset();
    healthMock.mockResolvedValue(healthValue(true));
    vi.mocked(api.collectScap).mockReset();
  });

  async function openScap() {
    const client = new QueryClient({
      defaultOptions: {
        queries: { retry: false },
        mutations: { retry: false },
      },
    });
    render(
      <QueryClientProvider client={client}>
        <CollectPage />
      </QueryClientProvider>,
    );
    await userEvent.click(screen.getByRole("tab", { name: "SCAP" }));
    const source = scapDemoSource("xccdf-qualified");
    await userEvent.upload(
      screen.getByLabelText("Local SCAP XML file"),
      new File([source.raw], "synthetic.xml", { type: "application/xml" }),
    );
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect SCAP" }),
      ).toBeEnabled(),
    );
    return { ...source, client };
  }

  it("refreshes authentication and submits the selected exact file bytes", async () => {
    const source = await openScap();
    const response = await scapDemoResponse(
      source.raw,
      source.request,
      "xccdf-qualified",
    );
    vi.mocked(api.collectScap).mockResolvedValue(response);
    await userEvent.click(screen.getByRole("button", { name: "Collect SCAP" }));
    expect(
      await screen.findByRole("region", { name: "SCAP collection result" }),
    ).toBeInTheDocument();
    expect(api.collectScap).toHaveBeenCalledExactlyOnceWith(
      source.raw,
      source.request,
      "",
    );
    expect(healthMock.mock.calls.length).toBeGreaterThan(1);
  });

  it("a fresh negative health response prevents SCAP submission", async () => {
    await openScap();
    healthMock.mockResolvedValue(healthValue(false));
    await userEvent.click(screen.getByRole("button", { name: "Collect SCAP" }));
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect SCAP" }),
      ).toBeDisabled(),
    );
    expect(api.collectScap).not.toHaveBeenCalled();
    expect(
      screen.queryByRole("region", { name: "SCAP collection result" }),
    ).not.toBeInTheDocument();
  });
  it.each([true, false])(
    "waits for delayed health confirmation (%s) before submitting",
    async (confirmed) => {
      const source = await openScap();
      const response = await scapDemoResponse(
        source.raw,
        source.request,
        "xccdf-qualified",
      );
      vi.mocked(api.collectScap).mockResolvedValue(response);
      let finish!: (value: ReturnType<typeof healthValue>) => void;
      healthMock.mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            finish = resolve;
          }),
      );
      await userEvent.click(
        screen.getByRole("button", { name: "Collect SCAP" }),
      );
      await screen.findByText(
        "Current authentication is required before collection.",
      );
      expect(api.collectScap).not.toHaveBeenCalled();
      await act(async () => {
        finish(healthValue(confirmed));
      });
      if (confirmed) {
        await screen.findByRole("region", { name: "SCAP collection result" });
        expect(api.collectScap).toHaveBeenCalledExactlyOnceWith(
          source.raw,
          source.request,
          "",
        );
      } else {
        await waitFor(() =>
          expect(
            screen.getByRole("button", { name: "Collect SCAP" }),
          ).toBeDisabled(),
        );
        expect(api.collectScap).not.toHaveBeenCalled();
        expect(
          screen.queryByRole("region", { name: "SCAP collection result" }),
        ).not.toBeInTheDocument();
      }
    },
  );

  it("refuses a failed delayed health refresh", async () => {
    await openScap();
    let fail!: (error: Error) => void;
    healthMock.mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          fail = reject;
        }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Collect SCAP" }));
    await screen.findByText(
      "Current authentication is required before collection.",
    );
    await act(async () => {
      fail(new Error("synthetic health failure"));
    });
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect SCAP" }),
      ).toBeDisabled(),
    );
    expect(api.collectScap).not.toHaveBeenCalled();
  });

  it("discards a response when authentication is revoked after submission", async () => {
    const source = await openScap();
    const response = await scapDemoResponse(
      source.raw,
      source.request,
      "xccdf-qualified",
    );
    let finish!: (value: typeof response) => void;
    vi.mocked(api.collectScap).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Collect SCAP" }));
    await waitFor(() => expect(api.collectScap).toHaveBeenCalledOnce());
    await act(async () => {
      source.client.setQueryData(["health"], healthValue(false));
    });
    await screen.findByText(
      "Current authentication is required before collection.",
    );
    await act(async () => {
      finish(response);
    });
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect SCAP" }),
      ).toBeDisabled(),
    );
    expect(
      screen.queryByRole("region", { name: "SCAP collection result" }),
    ).not.toBeInTheDocument();
  });

  it("discards a pending health confirmation after the selection changes", async () => {
    await openScap();
    let finish!: (value: ReturnType<typeof healthValue>) => void;
    healthMock.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Collect SCAP" }));
    await screen.findByText(
      "Current authentication is required before collection.",
    );
    fireEvent.change(screen.getByLabelText("Assessment index (zero-based)"), {
      target: { value: "1" },
    });
    await act(async () => {
      finish(healthValue(true));
    });
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Collect SCAP" }),
      ).toBeEnabled(),
    );
    expect(api.collectScap).not.toHaveBeenCalled();
  });
});

describe("CollectPage release cadence integration", () => {
  const fixture = RELEASE_DEMO_FIXTURES.find(
    (row) => row.id === "poll-observed",
  )!;
  beforeEach(async () => {
    vi.stubGlobal(
      "crypto",
      (await vi.importActual<{ webcrypto: Crypto }>("node:crypto")).webcrypto,
    );
    healthMock.mockReset().mockResolvedValue(healthValue(true));
    vi.mocked(api.collectReleaseCadence)
      .mockReset()
      .mockResolvedValue({
        rawJson: fixture.rawJson,
        result: JSON.parse(fixture.rawJson),
      });
    vi.mocked(api.releaseSeries).mockReset();
  });
  afterEach(() => vi.unstubAllGlobals());
  async function openReleaseTab() {
    const user = userEvent.setup();
    renderWithClient(<CollectPage />);
    await user.click(screen.getByRole("tab", { name: "Release cadence" }));
    return user;
  }
  function fillRelease() {
    fireEvent.change(screen.getByLabelText("GitHub owner"), {
      target: { value: fixture.request.owner },
    });
    fireEvent.change(screen.getByLabelText("GitHub repository"), {
      target: { value: fixture.request.repository },
    });
  }
  it("exposes the release action without starting observation or saving", async () => {
    await openReleaseTab();
    expect(screen.getByText("Observe upstream releases")).toBeInTheDocument();
    expect(
      screen.getByLabelText("Save release evidence locally"),
    ).not.toBeChecked();
    expect(api.collectReleaseCadence).not.toHaveBeenCalled();
    expect(api.releaseSeries).not.toHaveBeenCalled();
  });
  it("refreshes authentication before an explicit observation", async () => {
    const user = await openReleaseTab();
    const button = screen.getByRole("button", { name: "Observe releases" });
    await waitFor(() => expect(button).toBeEnabled());
    fillRelease();
    const priorHealthCalls = healthMock.mock.calls.length;
    await user.click(button);
    await screen.findByLabelText("Accepted release result");
    expect(healthMock.mock.calls.length).toBe(priorHealthCalls + 1);
    expect(api.collectReleaseCadence).toHaveBeenCalledWith(fixture.request, {
      signal: expect.any(AbortSignal),
    });
    expect(api.releaseSeries).not.toHaveBeenCalled();
  });
  it("refuses observation when the action-time auth refresh fails", async () => {
    const user = await openReleaseTab();
    const button = screen.getByRole("button", { name: "Observe releases" });
    await waitFor(() => expect(button).toBeEnabled());
    fillRelease();
    healthMock.mockResolvedValue(healthValue(false));
    await user.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    expect(api.collectReleaseCadence).not.toHaveBeenCalled();
  });
  it("keeps the release action disabled without configured authentication", async () => {
    healthMock.mockResolvedValue(healthValue(false));
    await openReleaseTab();
    await waitFor(() => expect(healthMock).toHaveBeenCalled());
    expect(
      screen.getByRole("button", { name: "Observe releases" }),
    ).toBeDisabled();
    expect(api.collectReleaseCadence).not.toHaveBeenCalled();
  });
});
