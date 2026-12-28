import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SecurityPostureBanner } from "@/components/common/SecurityPostureBanner";
import { api } from "@/lib/api";
import type { HealthResponse } from "@/types/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { health: vi.fn() } };
});

const mockedApi = vi.mocked(api);

async function renderWith(health: Partial<HealthResponse>, hostname?: string) {
  mockedApi.health.mockResolvedValue({
    status: "ok",
    version: "0.0.0",
    auth_configured: false,
    loopback_role: null,
    ...health,
  });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <SecurityPostureBanner hostname={hostname} />
    </QueryClientProvider>,
  );
  await waitFor(() =>
    expect(queryClient.getQueryData(["health"])).toBeDefined(),
  );
}

describe("SecurityPostureBanner", () => {
  beforeEach(() => vi.clearAllMocks());
  afterEach(() => vi.restoreAllMocks());

  it.each(["reader", "editor", "admin"] as const)(
    "tells a local session without a token who gets in and that it is %s",
    async (role) => {
      await renderWith({ loopback_role: role });
      const banner = await screen.findByRole("status");
      expect(banner).toHaveTextContent(
        `No API token is set, so only this computer can use this server. Role of this session: ${role}.`,
      );
      // What it said before v0.14, when that was true.
      expect(banner).not.toHaveTextContent(/anyone who can reach/i);
    },
  );

  it("does not claim that when a proxy passes strangers off as local", async () => {
    await renderWith({ loopback_role: "editor" }, "evidentia.internal");
    const banner = await screen.findByRole("status");
    expect(banner).not.toHaveTextContent(/only this computer/i);
    expect(banner).toHaveTextContent(
      /everybody who can reach evidentia\.internal has the role editor/i,
    );
    expect(banner).toHaveTextContent("--auth-token-file");
  });

  it("renders nothing when a token is set", async () => {
    await renderWith({ auth_configured: true });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("renders nothing for a caller that a login in front of the API has named", async () => {
    await renderWith({ auth_configured: false, loopback_role: null });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});
