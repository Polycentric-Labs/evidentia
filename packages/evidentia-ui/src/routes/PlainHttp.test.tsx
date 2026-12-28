import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { demoApi } from "@/lib/demo/demo-api";
import { scapDemoSource } from "@/lib/demo/scap-fixtures";
import { FrameworkDetailPage } from "@/routes/FrameworkDetailPage";
import { ReleaseCadenceCollectAction } from "@/routes/ReleaseCadenceCollectAction";
import { ReleaseSeriesAction } from "@/routes/ReleaseSeriesAction";
import { ScapCollectAction } from "@/routes/ScapCollectAction";

vi.mock("@/lib/demo", () => ({ IS_DEMO: false }));

/**
 * A page that came over plain http from another computer. The browser gives it no
 * `crypto.subtle`, so the console cannot check any digest there.
 */
const fetchMock = vi.fn<typeof fetch>();
beforeEach(() => {
  vi.stubGlobal("crypto", { randomUUID: () => "0" });
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const REASON = /only on a page that came over https or from localhost/;

function openFramework(id: string, status: number, body: unknown) {
  const catalogRequests: string[] = [];
  fetchMock.mockImplementation(async (input) => {
    const { pathname } = new URL(String(input), "http://console.test");
    if (pathname !== "/api/health") catalogRequests.push(pathname);
    // The reader takes only the Uint8Array of the page, and Response makes another.
    const answer = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          new Uint8Array(new TextEncoder().encode(JSON.stringify(body))),
        );
        controller.close();
      },
    });
    return new Response(answer, {
      status: pathname === "/api/health" ? 503 : status,
    });
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/frameworks/${id}`]}>
        <Routes>
          <Route path="/frameworks/:id" element={<FrameworkDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return catalogRequests;
}

it.each(["au-ism", "cisa-scuba"])(
  "says why %s cannot be shown, and does not load it for nothing",
  async (id) => {
    const requests = openFramework(id, 200, {});
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(id);
    expect(alert).toHaveTextContent(REASON);
    expect(screen.queryByText("Framework not found")).not.toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Back to frameworks" }),
    ).toHaveAttribute("href", "/frameworks");
    expect(requests).toEqual([]);
  },
);

it("shows a framework without digests as always", async () => {
  const catalog = await demoApi.getFramework("nist-csf-2.0");
  openFramework("nist-csf-2.0", 200, catalog);
  expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
    catalog.framework_name,
  );
  expect(screen.queryByText(REASON)).not.toBeInTheDocument();
});

it("still says that a framework is missing when it is", async () => {
  openFramework("no-such-framework", 404, { detail: "no" });
  expect(await screen.findByText("Framework not found")).toBeInTheDocument();
  expect(screen.queryByText(REASON)).not.toBeInTheDocument();
});

it("does not blame a valid SCAP file", () => {
  render(<ScapCollectAction freshAuth verifyAuth={async () => true} />);
  expect(screen.getByRole("alert")).toHaveTextContent(REASON);
  const { raw } = scapDemoSource("xccdf-qualified");
  fireEvent.change(screen.getByLabelText("Local SCAP XML file"), {
    target: { files: [new File([raw], "synthetic.xml")] },
  });
  const button = screen.getByRole("button", { name: "Collect SCAP" });
  expect(button).toBeDisabled();
  fireEvent.click(button);
  expect(screen.queryByText(/Check the selected file/)).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent(REASON);
  expect(fetchMock).not.toHaveBeenCalled();
});

// The server would save the evidence of a poll whose answer the console then refuses.
it.each([
  ["Observe releases", ReleaseCadenceCollectAction],
  ["Evaluate release spacing", ReleaseSeriesAction],
])("sends nothing for %s", (name, Panel) => {
  render(<Panel freshAuth verifyAuth={async () => true} />);
  expect(screen.getByRole("alert")).toHaveTextContent(REASON);
  const button = screen.getByRole("button", { name });
  expect(button).toBeDisabled();
  fireEvent.click(button);
  expect(fetchMock).not.toHaveBeenCalled();
});
