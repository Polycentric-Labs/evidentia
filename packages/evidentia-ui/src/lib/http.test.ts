import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  apiFetch,
  getSession,
  onSessionChange,
  signIn,
  signOut,
  subscribeSession,
} from "@/lib/http";

const demo = vi.hoisted(() => ({ flag: false }));
vi.mock("@/lib/demo", () => ({
  get IS_DEMO() {
    return demo.flag;
  },
}));

const TOKEN = "t".repeat(24);
const OTHER_TOKEN = "u".repeat(24);

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const ok = () => json(200, { providers: {} });

const MESSAGE = "This request needs a credential.";
/** The 401 of a server with a token set. */
const tokenWanted = () =>
  json(401, {
    detail: { error: "authentication_required", message: MESSAGE },
    reason: "invalid bearer token",
    provider: "local-token",
  });
/** The 401 of a server without one, for a browser on another machine. */
const strangerRefused = () =>
  json(401, { detail: { error: "authentication_required", message: MESSAGE } });
const readDenied = () =>
  json(403, {
    detail: {
      error: "rbac_denied",
      action: "read",
      identity: "anonymous",
      message: "The operator sets the role with --loopback-role.",
    },
  });

const fetchMock = vi.fn<typeof fetch>();

const lastCall = () => fetchMock.mock.calls.length - 1;

function authorizationOf(call: number): string | null {
  return new Headers(fetchMock.mock.calls[call][1]?.headers).get(
    "Authorization",
  );
}

/** A request whose answer ends the session is cancelled with everything else. */
const expectEnded = (request: Promise<Response>) =>
  expect(request).rejects.toMatchObject({ name: "AbortError" });

/** A fetch that answers only when its signal is aborted. */
const hangUntilAborted: typeof fetch = (_url, init) =>
  new Promise((_resolve, reject) => {
    const signal = init!.signal!;
    signal.addEventListener("abort", () => reject(signal.reason));
  });

beforeEach(() => {
  demo.flag = false;
  fetchMock.mockReset();
  fetchMock.mockImplementation(async () => ok());
  vi.stubGlobal("fetch", fetchMock);
  signOut();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("where the token goes", () => {
  it("adds it to a request for the API of this server", async () => {
    await signIn(TOKEN);
    await apiFetch("/api/config");
    expect(fetchMock.mock.calls[lastCall()][0]).toBe("/api/config");
    expect(authorizationOf(lastCall())).toBe(`Bearer ${TOKEN}`);
  });

  it("keeps the caller's own headers, method and body", async () => {
    await signIn(TOKEN);
    await apiFetch("/api/gap/analyze?x=1", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/plain" },
      body: "{}",
    });
    const [url, init] = fetchMock.mock.calls[lastCall()];
    expect(url).toBe("/api/gap/analyze?x=1");
    expect(init?.method).toBe("POST");
    expect(init?.body).toBe("{}");
    const headers = new Headers(init?.headers);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("Accept")).toBe("text/plain");
  });

  it("changes nothing about a request without a token", async () => {
    const init = { headers: { Accept: "application/json" } };
    await apiFetch("/api/config", init);
    expect(fetchMock).toHaveBeenCalledWith("/api/config", init);
    expect(fetchMock.mock.calls[0][1]).toBe(init);
  });

  it.each([
    ["another host", "https://evil.example/api/config"],
    ["a scheme-relative URL", "//evil.example/api/config"],
    ["a backslash as the second slash", "/\\evil.example/api/config"],
    ["backslashes only", "\\\\evil.example\\api\\config"],
    ["a tab between the slashes", "/\t/evil.example/api/config"],
    [
      "user information in front of another host",
      "http://localhost:3000@evil.example/api/",
    ],
    ["another port", "http://localhost:3999/api/config"],
    ["another scheme", "https://localhost:3000/api/config"],
    ["a path that climbs out of /api/", "/api/../login"],
    ["an encoded climb", "/api/%2e%2e/login"],
    ["a climb with backslashes", "/api\\..\\login"],
    ["a path that only starts like it", "/apiary"],
    ["the bare prefix", "/api"],
    ["a page of the console", "/collect"],
    ["a blob", "blob:http://localhost:3000/5"],
    ["a data URL", "data:application/json,{}"],
  ])("sends nothing at all to %s", async (_name, url) => {
    await signIn(TOKEN);
    const before = fetchMock.mock.calls.length;
    await expect(apiFetch(url)).rejects.toThrow(TypeError);
    expect(fetchMock.mock.calls.length).toBe(before);
  });

  it("decides on the resolved URL, also when it is spelled in full", async () => {
    await signIn(TOKEN);
    await apiFetch(`${window.location.origin}/api/x/../config`);
    expect(fetchMock.mock.calls[lastCall()][0]).toBe("/api/config");
    expect(authorizationOf(lastCall())).toBe(`Bearer ${TOKEN}`);
  });

  it("resolves against the document base, so that a foreign one gets nothing", async () => {
    await signIn(TOKEN);
    const before = fetchMock.mock.calls.length;
    const base = document.createElement("base");
    base.href = "https://evil.example/";
    document.head.append(base);
    try {
      await expect(apiFetch("/api/config")).rejects.toThrow(TypeError);
    } finally {
      base.remove();
    }
    expect(fetchMock.mock.calls.length).toBe(before);
  });

  it("never follows a redirect with the token, and leaves nothing in the HTTP cache", async () => {
    await signIn(TOKEN);
    await apiFetch("/api/config", { redirect: "follow", cache: "force-cache" });
    const init = fetchMock.mock.calls[lastCall()][1];
    expect(init?.redirect).toBe("error");
    expect(init?.cache).toBe("no-store");
  });
});

describe("where the token stays", () => {
  it("is in no storage, cookie, URL or session snapshot", async () => {
    await signIn(TOKEN);
    expect(JSON.stringify({ ...localStorage })).not.toContain(TOKEN);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(TOKEN);
    expect(document.cookie).not.toContain(TOKEN);
    expect(window.location.href).not.toContain(TOKEN);
    expect(JSON.stringify(history.state)).not.toContain(TOKEN);
    expect(JSON.stringify(getSession())).not.toContain(TOKEN);
  });

  it.each([
    ["a line break inside", `${TOKEN}\n${TOKEN}`],
    ["a character that no header can carry", `${TOKEN}\u20ac`],
    ["a control character", `${TOKEN}\u0007x`],
    ["nothing but blanks", "  \n"],
  ])("refuses %s before anything is sent", async (_name, token) => {
    expect(await signIn(token)).toBe("malformed");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(getSession().signedIn).toBe(false);
  });

  it("drops the blanks that a paste adds", async () => {
    expect(await signIn(`  ${TOKEN}\n`)).toBe("accepted");
    expect(authorizationOf(0)).toBe(`Bearer ${TOKEN}`);
  });
});

describe("when the console asks", () => {
  it("starts out undecided and opens on the first answer of a data route", async () => {
    // The sign-out in beforeEach is a decision already, so load a fresh copy.
    vi.resetModules();
    const fresh = await import("@/lib/http");
    expect(fresh.getSession().kind).toBe("unknown");
    await fresh.apiFetch("/api/health");
    await fresh.apiFetch("/api/version");
    expect(fresh.getSession().kind).toBe("unknown");
    await fresh.apiFetch("/api/llm-status");
    expect(fresh.getSession()).toEqual({ kind: "open", signedIn: false });
  });

  it("asks for a token when the server names its provider", async () => {
    await apiFetch("/api/config");
    fetchMock.mockResolvedValue(tokenWanted());
    await expectEnded(apiFetch("/api/config"));
    expect(getSession()).toEqual({
      kind: "sign-in",
      signedIn: false,
      notice: null,
    });
  });

  it("does not ask when no token could help", async () => {
    fetchMock.mockResolvedValue(strangerRefused());
    await expectEnded(apiFetch("/api/config"));
    expect(getSession()).toEqual({ kind: "remote", signedIn: false });
  });

  it("does not take the 401 of a proxy for one of this server", async () => {
    await apiFetch("/api/config");
    fetchMock.mockResolvedValue(
      new Response("<h1>401 Authorization Required</h1>", { status: 401 }),
    );
    await apiFetch("/api/config");
    expect(getSession().kind).toBe("open");
  });

  it.each([
    ["never ends", new ReadableStream<Uint8Array>()],
    [
      "is far longer than a refusal",
      new ReadableStream<Uint8Array>({
        pull: (controller) => controller.enqueue(new Uint8Array(8192).fill(32)),
      }),
    ],
  ])("does not wait for a 401 body that %s", async (_name, body) => {
    fetchMock.mockResolvedValue(
      new Response(body, {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect((await apiFetch("/api/config")).status).toBe(401);
  });

  it("carries the server's message when the caller may not read anything", async () => {
    fetchMock.mockResolvedValue(readDenied());
    await expect(apiFetch("/api/config")).rejects.toThrow("--loopback-role");
    expect(getSession()).toEqual({
      kind: "denied",
      signedIn: false,
      message: "The operator sets the role with --loopback-role.",
    });
  });

  it("stays open when only one action is denied", async () => {
    await apiFetch("/api/config");
    fetchMock.mockResolvedValue(
      json(403, {
        detail: { error: "rbac_denied", action: "admin", message: "no" },
      }),
    );
    await expect(
      apiFetch("/api/config", { method: "PUT" }),
    ).rejects.toMatchObject({ status: 403, message: "no" });
    expect(getSession().kind).toBe("open");
  });

  it("leaves the body of a refusal readable for the caller", async () => {
    fetchMock.mockResolvedValue(tokenWanted());
    const response = await apiFetch("/api/config");
    expect((await response.json()).detail.message).toBe(MESSAGE);
  });
});

describe("a refused token", () => {
  it("is forgotten at once, and the form can say so", async () => {
    fetchMock.mockResolvedValue(tokenWanted());
    expect(await signIn(TOKEN)).toBe("refused");
    expect(getSession()).toEqual({
      kind: "sign-in",
      signedIn: false,
      notice: "refused",
    });
    fetchMock.mockImplementation(async () => ok());
    await apiFetch("/api/config");
    expect(authorizationOf(lastCall())).toBeNull();
  });

  it("ends a running session when the server restarts with another one", async () => {
    await signIn(TOKEN);
    expect(getSession()).toEqual({ kind: "open", signedIn: true });
    fetchMock.mockResolvedValue(tokenWanted());
    await expectEnded(apiFetch("/api/config"));
    expect(getSession()).toMatchObject({ kind: "sign-in", notice: "refused" });
  });

  it("is not kept when the server cannot be reached", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    expect(await signIn(TOKEN)).toBe("unreachable");
    expect(getSession().signedIn).toBe(false);
    fetchMock.mockImplementation(async () => json(502, {}));
    expect(await signIn(TOKEN)).toBe("unreachable");
    expect(getSession().signedIn).toBe(false);
    fetchMock.mockImplementation(async () => ok());
    await apiFetch("/api/config");
    expect(authorizationOf(lastCall())).toBeNull();
  });

  it("does not sign out somebody who has entered a new one meanwhile", async () => {
    await signIn(TOKEN);
    let answerOld!: (response: Response) => void;
    fetchMock.mockImplementationOnce(
      () => new Promise((resolve) => (answerOld = resolve)),
    );
    const old = apiFetch("/api/config").catch((error: unknown) => error);
    signOut();
    await signIn(OTHER_TOKEN);
    answerOld(tokenWanted());
    await old;
    expect(getSession()).toEqual({ kind: "open", signedIn: true });
    await apiFetch("/api/config");
    expect(authorizationOf(lastCall())).toBe(`Bearer ${OTHER_TOKEN}`);
  });

  it("ignores an old refusal whose body arrives after the new sign-in", async () => {
    await signIn(TOKEN);
    let finish!: () => void;
    const slowBody = new ReadableStream<Uint8Array>({
      start(controller) {
        finish = () => {
          controller.enqueue(
            new TextEncoder().encode(
              JSON.stringify({
                detail: { error: "authentication_required", message: MESSAGE },
                provider: "local-token",
              }),
            ),
          );
          controller.close();
        };
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(slowBody, {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const old = apiFetch("/api/config").catch((error: unknown) => error);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await signIn(OTHER_TOKEN);
    finish();
    await old;
    expect(getSession()).toEqual({ kind: "open", signedIn: true });
  });
});

describe("the end of a session", () => {
  it("cancels what is running, forgets the token and tells the listeners", async () => {
    await signIn(TOKEN);
    const signals: AbortSignal[] = [];
    fetchMock.mockImplementation((url, init) => {
      signals.push(init!.signal!);
      return hangUntilAborted(url, init);
    });
    const running = apiFetch("/api/config");
    const withSignal = apiFetch("/api/explain/a/b", {
      signal: new AbortController().signal,
    });
    const changed = vi.fn();
    const stopListening = onSessionChange(changed);

    signOut();

    await expect(running).rejects.toMatchObject({ name: "AbortError" });
    await expect(withSignal).rejects.toMatchObject({ name: "AbortError" });
    expect(signals.map((signal) => signal.aborted)).toEqual([true, true]);
    expect(changed).toHaveBeenCalled();
    expect(getSession()).toEqual({
      kind: "sign-in",
      signedIn: false,
      notice: "signed-out",
    });
    stopListening();
  });

  it("cuts a stream that is already being read", async () => {
    await signIn(TOKEN);
    fetchMock.mockImplementation(async (_url, init) => {
      const signal = init!.signal!;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("data: 1\n\n"));
          signal.addEventListener("abort", () =>
            controller.error(signal.reason),
          );
        },
      });
      return new Response(body, { status: 200 });
    });
    const reader = (await apiFetch("/api/explain/a/b")).body!.getReader();
    await reader.read();
    const next = reader.read();
    signOut();
    await expect(next).rejects.toMatchObject({ name: "AbortError" });
  });

  it("still lets the caller cancel its own request", async () => {
    await signIn(TOKEN);
    fetchMock.mockImplementation(hangUntilAborted);
    const caller = new AbortController();
    const request = apiFetch("/api/config", { signal: caller.signal });
    caller.abort();
    await expect(request).rejects.toMatchObject({ name: "AbortError" });
  });

  it("tells the listeners when a refusal ends it, before anybody can render", async () => {
    await signIn(TOKEN);
    const order: string[] = [];
    const stops = [
      onSessionChange(() => order.push("clear the data")),
      subscribeSession(() => order.push("render")),
    ];
    fetchMock.mockResolvedValue(tokenWanted());
    await expectEnded(apiFetch("/api/config"));
    expect(order).toEqual(["clear the data", "render"]);
    stops.forEach((stop) => stop());
  });

  it("happens by itself when the browser freezes the page to bring it back later", async () => {
    await signIn(TOKEN);
    const leave = (persisted: boolean) =>
      window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted }));
    leave(false);
    expect(getSession().signedIn).toBe(true);
    leave(true);
    expect(getSession()).toEqual({
      kind: "sign-in",
      signedIn: false,
      notice: null,
    });
  });

  it("does not touch a session without a token when the page is frozen", async () => {
    await signIn(TOKEN);
    signOut();
    await apiFetch("/api/config");
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    );
    expect(getSession()).toEqual({ kind: "open", signedIn: false });
  });
});

describe("the demo build", () => {
  it("sends nothing", async () => {
    demo.flag = true;
    await expect(apiFetch("/api/config")).rejects.toThrow(/demo/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
