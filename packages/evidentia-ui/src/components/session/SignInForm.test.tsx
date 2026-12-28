import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SignInForm } from "@/components/session/SignInForm";
import { getSession, signOut } from "@/lib/http";

const TOKEN = "t".repeat(24);
const fetchMock = vi.fn<typeof fetch>();
const answer = (status: number, body: unknown) =>
  fetchMock.mockImplementation(
    async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
  );
const refuse = () =>
  answer(401, {
    detail: { error: "authentication_required", message: "m" },
    reason: "invalid bearer token",
    provider: "local-token",
  });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  signOut();
});
afterEach(() => vi.unstubAllGlobals());

const field = () => screen.getByLabelText<HTMLInputElement>("API token");
const submit = () => screen.getByRole("button");

describe("SignInForm", () => {
  it("has a labelled field that has the focus and that a password manager can fill", () => {
    render(<SignInForm notice={null} exposed={false} />);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Sign in to Evidentia",
    );
    expect(field()).toHaveFocus();
    expect(submit()).toHaveAccessibleName("Sign in");
    expect(field()).toHaveAttribute("type", "password");
    expect(field()).toHaveAttribute("autocomplete", "current-password");
    expect(screen.getByRole("alert")).toBeEmptyDOMElement();
  });

  it("says that a reload asks again, and offers to remember nothing", () => {
    render(<SignInForm notice={null} exposed={false} />);
    expect(field()).toHaveAccessibleDescription(/reload/i);
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });

  it("cannot put the token in the address, even if the browser submits the form itself", () => {
    render(<SignInForm notice={null} exposed={false} />);
    expect(field().form).toHaveAttribute("method", "post");
    expect(field()).not.toHaveAttribute("name");
  });

  it("works with the keyboard alone and keeps nothing after success", async () => {
    answer(200, {});
    const user = userEvent.setup();
    render(<SignInForm notice={null} exposed={false} />);
    await user.keyboard(`${TOKEN}{Enter}`);
    await waitFor(() => expect(getSession().signedIn).toBe(true));
    expect(field()).toHaveValue("");
    expect(document.body.innerHTML).not.toContain(TOKEN);
  });

  it("forgets a refused token, says so and takes the next one", async () => {
    refuse();
    const user = userEvent.setup();
    const view = render(<SignInForm notice={null} exposed={false} />);
    await user.type(field(), TOKEN);
    await user.click(submit());
    await waitFor(() => expect(field()).toHaveValue(""));
    expect(getSession()).toMatchObject({ notice: "refused" });
    view.rerender(<SignInForm notice="refused" exposed={false} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/refused/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/forgotten/i);
    expect(field()).toHaveAttribute("aria-invalid", "true");
    expect(field()).toHaveAccessibleDescription(/refused/i);
    expect(field()).toHaveFocus();
  });

  it("keeps the input for another attempt when the server does not answer", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    const user = userEvent.setup();
    render(<SignInForm notice={null} exposed={false} />);
    await user.type(field(), `${TOKEN}{Enter}`);
    expect(await screen.findByText(/did not answer/i)).toBeInTheDocument();
    expect(field()).toHaveValue(TOKEN);
    expect(getSession().signedIn).toBe(false);
  });

  it("explains input that cannot be a token without repeating it", async () => {
    const user = userEvent.setup();
    render(<SignInForm notice={null} exposed={false} />);
    await user.type(field(), `${TOKEN}\u20ac{Enter}`);
    const alert = await screen.findByText(/cannot be a token/i);
    expect(alert).not.toHaveTextContent(TOKEN);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends one request for an impatient double submit", async () => {
    let release!: (response: Response) => void;
    fetchMock.mockImplementation(
      () => new Promise((resolve) => (release = resolve)),
    );
    const user = userEvent.setup();
    render(<SignInForm notice={null} exposed={false} />);
    await user.type(field(), `${TOKEN}{Enter}{Enter}`);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(submit()).toHaveAttribute("aria-disabled", "true");
    await act(async () => release(new Response("{}", { status: 200 })));
  });

  it("confirms a sign-out", () => {
    render(<SignInForm notice="signed-out" exposed={false} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/signed out/i);
    expect(field()).toHaveAttribute("aria-invalid", "false");
  });

  it("warns on a connection that everybody can read, and still works", async () => {
    answer(200, {});
    const user = userEvent.setup();
    const { rerender } = render(<SignInForm notice={null} exposed={false} />);
    expect(screen.queryByText(/unencrypted/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/SCAP/)).not.toBeInTheDocument();
    rerender(<SignInForm notice={null} exposed />);
    expect(screen.getByText(/unencrypted/i)).toBeInTheDocument();
    // These parts check digests, which a browser refuses on such a page.
    const limits = screen.getByText(/need https or localhost/);
    for (const part of ["au-ism", "cisa-scuba", "SCAP", "Release cadence"])
      expect(limits).toHaveTextContent(part);
    expect(screen.getByRole("link", { name: /proxy/i })).toHaveAttribute(
      "href",
      expect.stringContaining("docs/air-gapped.md#several-people-behind-nginx"),
    );
    await user.type(field(), `${TOKEN}{Enter}`);
    await waitFor(() => expect(getSession().signedIn).toBe(true));
  });
});
