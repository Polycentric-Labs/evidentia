import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { getSession, signIn } from "@/lib/http";

import { AppLayout } from "./AppLayout";

vi.mock("@tanstack/react-query", () => ({
  useQuery: () => ({ data: undefined, isError: false }),
}));
vi.mock("@/hooks/use-theme", () => ({
  useTheme: () => ({ theme: "light", toggle: vi.fn() }),
}));
vi.mock("@/components/common/SecurityPostureBanner", () => ({
  SecurityPostureBanner: () => null,
}));
vi.mock("@/lib/api", () => ({ api: {} }));
vi.mock("@/lib/demo", () => ({ IS_DEMO: false }));

function CurrentPage() {
  return <h1>{useLocation().pathname}</h1>;
}

function renderAt(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route element={<AppLayout />}>
          <Route path="*" element={<CurrentPage />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

describe("Console page navigation", () => {
  it("navigates from the mobile page selector without losing the route outlet", async () => {
    const user = userEvent.setup();
    renderAt("/collect");
    const pages = screen.getByRole("combobox", { name: "Page" });
    expect(pages).toHaveValue("/collect");
    await user.selectOptions(pages, "/retention");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "/retention",
    );
    expect(pages).toHaveValue("/retention");
    await user.selectOptions(pages, "/collect");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "/collect",
    );
  });

  it("selects the specific nested route and preserves its desktop current-page link", () => {
    renderAt("/ai-gov/acquisitions");
    expect(screen.getByRole("combobox", { name: "Page" })).toHaveValue(
      "/ai-gov/acquisitions",
    );
    expect(
      screen.getByRole("link", { name: /AI Acquisitions/ }),
    ).toHaveAttribute("aria-current", "page");
    expect(
      screen.getByRole("link", { name: /^AI Governance/ }),
    ).not.toHaveAttribute("aria-current");
  });
});

describe("Sign-out", () => {
  const answerWith = (status: number) =>
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("{}", { status })),
    );
  afterEach(() => vi.unstubAllGlobals());

  it("is offered only to a session with a token, and ends it", async () => {
    renderAt("/collect");
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();

    answerWith(200);
    await act(() => signIn("t".repeat(24)));
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "Sign out" }));

    expect(getSession()).toEqual({
      kind: "sign-in",
      signedIn: false,
      notice: "signed-out",
    });
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });
});
