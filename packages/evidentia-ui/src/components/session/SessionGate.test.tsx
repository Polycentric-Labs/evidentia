import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type * as Http from "@/lib/http";

const demo = vi.hoisted(() => ({ flag: false }));
vi.mock("@/lib/demo", () => ({
  get IS_DEMO() {
    return demo.flag;
  },
}));

const TOKEN = "t".repeat(24);
const fetchMock = vi.fn<typeof fetch>();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

/** Answer like a server; `dataRoute` is what every route except the health route says. */
function server(dataRoute: () => Response | Promise<Response>, health = {}) {
  fetchMock.mockImplementation(async (url) =>
    url === "/api/health"
      ? json(200, {
          status: "ok",
          version: "0",
          auth_configured: true,
          loopback_role: null,
          ...health,
        })
      : dataRoute(),
  );
}
const providers = () => json(200, { providers: {}, configured_model: "m" });
const wantsToken = () =>
  json(401, {
    detail: { error: "authentication_required", message: "m" },
    reason: "r",
    provider: "local-token",
  });
const refusesStranger = () =>
  json(401, { detail: { error: "authentication_required", message: "m" } });
const DENIED = "The operator sets the role with --loopback-role.";
const deniesRead = () =>
  json(403, {
    detail: {
      error: "rbac_denied",
      action: "read",
      identity: "anonymous",
      message: DENIED,
    },
  });

let http: typeof Http;
let queryClient: QueryClient;

/** The state of the module is that of one page load, so every test loads it again. */
async function renderConsole() {
  vi.resetModules();
  http = await import("@/lib/http");
  const { SessionGate } = await import("@/components/session/SessionGate");
  queryClient = new QueryClient({ defaultOptions: { queries: { retry: 1 } } });
  const view = render(
    <QueryClientProvider client={queryClient}>
      <SessionGate>
        <p>THE CONSOLE</p>
      </SessionGate>
    </QueryClientProvider>,
  );
  return view;
}

beforeEach(() => {
  demo.flag = false;
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const theForm = () => screen.findByLabelText("API token");

describe("SessionGate", () => {
  it("shows neither pages nor form until a data route has answered", async () => {
    let answer!: (response: Response) => void;
    server(() => new Promise((resolve) => (answer = resolve)));
    await renderConsole();
    await waitFor(() => expect(answer).toBeDefined());
    expect(screen.getByRole("status")).toHaveTextContent("Loading");
    expect(screen.queryByText("THE CONSOLE")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
    await act(async () => answer(providers()));
    expect(await screen.findByText("THE CONSOLE")).toBeInTheDocument();
  });

  it("asks nothing of a local caller or behind a proxy that adds the header", async () => {
    server(providers);
    await renderConsole();
    expect(await screen.findByText("THE CONSOLE")).toBeInTheDocument();
    expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
  });

  it("asks for the token that the server wants, and opens with it", async () => {
    server(wantsToken);
    await renderConsole();
    const input = await theForm();
    expect(input).toHaveFocus();
    expect(screen.queryByText("THE CONSOLE")).not.toBeInTheDocument();
    server(providers);
    await userEvent.setup().type(input, `${TOKEN}{Enter}`);
    expect(await screen.findByText("THE CONSOLE")).toBeInTheDocument();
  });

  it("does not ask when a token cannot help, and names both settings", async () => {
    server(refusesStranger, { auth_configured: false });
    await renderConsole();
    const heading = await screen.findByRole("heading", { level: 1 });
    expect(heading).toHaveTextContent(/only its own computer/i);
    expect(heading).toHaveFocus();
    expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
    const main = screen.getByRole("main");
    expect(main).toHaveTextContent("--auth-token-file");
    expect(main).toHaveTextContent("EVIDENTIA_API_AUTH_TOKEN_FILE");
  });

  it("asks again on request, after the operator has set a token", async () => {
    server(refusesStranger, { auth_configured: false });
    await renderConsole();
    const again = await screen.findByRole("button", { name: /try again/i });
    server(wantsToken);
    await userEvent.setup().click(again);
    expect(await theForm()).toBeInTheDocument();
  });

  it("shows the server's message when the role may not read anything", async () => {
    server(deniesRead, { auth_configured: false, loopback_role: "deny" });
    await renderConsole();
    expect(await screen.findByText(DENIED)).toBeInTheDocument();
    expect(screen.queryByText("THE CONSOLE")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /sign out/i }),
    ).not.toBeInTheDocument();
  });

  it("offers the sign-out to a token that the policy denies", async () => {
    server(wantsToken);
    await renderConsole();
    const input = await theForm();
    server(deniesRead);
    const user = userEvent.setup();
    await user.type(input, `${TOKEN}{Enter}`);
    expect(await screen.findByText(DENIED)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /sign out/i }));
    expect(await theForm()).toHaveValue("");
  });

  it("shows the pages when the server is down, so that they can say so", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    await renderConsole();
    expect(await screen.findByText("THE CONSOLE")).toBeInTheDocument();
  });

  it("clears the query cache and the wizard when a session ends, and not before", async () => {
    server(wantsToken);
    await renderConsole();
    const input = await theForm();
    server(providers);
    await userEvent.setup().type(input, `${TOKEN}{Enter}`);
    await screen.findByText("THE CONSOLE");
    const { useWizardStore } = await import("@/lib/wizard-store");
    queryClient.setQueryData(["gap-reports"], { reports: ["secret"] });
    useWizardStore.getState().updateForm({ organization: "Acme" });
    useWizardStore.getState().setPath("wizard");
    expect(queryClient.getQueryData(["gap-reports"])).toBeDefined();

    act(() => http.signOut());

    expect(await theForm()).toBeInTheDocument();
    expect(screen.queryByText("THE CONSOLE")).not.toBeInTheDocument();
    expect(queryClient.getQueryCache().getAll()).toEqual([]);
    expect(queryClient.getMutationCache().getAll()).toEqual([]);
    expect(useWizardStore.getState()).toMatchObject({
      path: null,
      preview: null,
      uploadFile: null,
      form: { organization: "" },
    });
    expect(JSON.stringify(queryClient.getQueryCache())).not.toContain(TOKEN);
  });

  it("returns to the form when the server refuses the token later", async () => {
    server(wantsToken);
    await renderConsole();
    const input = await theForm();
    server(providers);
    await userEvent.setup().type(input, `${TOKEN}{Enter}`);
    await screen.findByText("THE CONSOLE");
    server(wantsToken);
    await act(async () => {
      await http.apiFetch("/api/config").catch(() => undefined);
    });
    expect(await theForm()).toHaveFocus();
    expect(screen.getByRole("alert")).toHaveTextContent(/refused/i);
  });

  it("is not there in the demo build, which sends nothing", async () => {
    demo.flag = true;
    await renderConsole();
    expect(screen.getByText("THE CONSOLE")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
