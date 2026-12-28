/**
 * The one way from the console to the API, and the only place that knows the token.
 *
 * Every request to `/api/` goes through {@link apiFetch}; an ESLint rule refuses
 * `fetch` anywhere else. The token lives in a variable of this module and nowhere
 * else, so a reload forgets it.
 *
 * The answers decide what the console shows, see {@link SessionState}. They are
 * better evidence than `auth_configured`: behind a proxy that adds the token, the
 * server has one configured and the browser still needs none.
 */

import { AccessDeniedError } from "@/lib/api-error";
import { IS_DEMO } from "@/lib/demo";

export type SessionState =
  /** No data route has answered yet. */
  | { kind: "unknown"; signedIn: false }
  /** The data routes answer. `signedIn` says whether this console holds a token. */
  | { kind: "open"; signedIn: boolean }
  /** The server wants a token that this console does not have. */
  | { kind: "sign-in"; signedIn: false; notice: "refused" | "signed-out" | null }
  /** The server has no token set and refuses this browser, so none can help. */
  | { kind: "remote"; signedIn: false }
  /** The role of the caller does not allow it to read anything. */
  | { kind: "denied"; signedIn: boolean; message: string };

export type SignInOutcome = "accepted" | "refused" | "malformed" | "unreachable";

/** What one token, or the lack of one, has started. A new token gets a new session. */
interface Session {
  readonly token: string | null;
  readonly running: AbortController;
}

const PROBE_PATH = "/api/llm-status";

/** Anybody may read these, so their answers say nothing about the caller. */
const OPEN_PATHS = new Set(["/api/health", "/api/version"]);

let session: Session = { token: null, running: new AbortController() };
let state: SessionState = { kind: "unknown", signedIn: false };
const stateListeners = new Set<() => void>();
const changeListeners = new Set<() => void>();

export const getSession = (): SessionState => state;

/** Call `listener` after every change of {@link getSession}. Returns the way to stop. */
export function subscribeSession(listener: () => void): () => void {
  stateListeners.add(listener);
  return () => void stateListeners.delete(listener);
}

/**
 * Call `listener` when the data loaded so far is no longer for this session, and
 * before anybody renders the new state. Returns the way to stop.
 */
export function onSessionChange(listener: () => void): () => void {
  changeListeners.add(listener);
  return () => void changeListeners.delete(listener);
}

function publish(next: SessionState): void {
  state = next;
  stateListeners.forEach((listener) => listener());
}

/** Cancel what the last session started, forget its token and start another one. */
function startSession(token: string | null): void {
  const last = session;
  session = { token, running: new AbortController() };
  last.running.abort();
  changeListeners.forEach((listener) => listener());
}

function endSession(next: SessionState): void {
  startSession(null);
  publish(next);
}

export function signOut(): void {
  endSession({ kind: "sign-in", signedIn: false, notice: "signed-out" });
}

/** Ask the server whether it accepts `input`, and keep it only if it does. */
export async function signIn(input: string): Promise<SignInOutcome> {
  const token = input.trim();
  // Checked here because the browser quotes a header value it cannot send in its error.
  if (!/^[\x20-\x7e]+$/.test(token)) return "malformed";
  startSession(token);
  const mine = session;
  publish({ kind: "sign-in", signedIn: false, notice: null });
  await checkSession();
  if (session !== mine) return "refused";
  if (state.kind !== "sign-in") return "accepted";
  startSession(null);
  return "unreachable";
}

/** Ask a data route again whether it answers this browser now. */
export async function checkSession(): Promise<void> {
  await apiFetch(PROBE_PATH).catch(() => undefined);
}

/** Return the path to request, or refuse a URL that is not under `/api/` of this server. */
function apiPath(input: string): string {
  // fetch resolves against the same base, so what is checked here is what gets requested.
  const url = new URL(input, document.baseURI);
  if (url.origin !== window.location.origin || !url.pathname.startsWith("/api/"))
    throw new TypeError("The console sends requests only to /api/ of its own server.");
  return url.pathname + url.search;
}

function withToken(
  init: RequestInit | undefined,
  { token, running }: Session,
): RequestInit | undefined {
  if (token === null) return init;
  const signal = init?.signal
    ? AbortSignal.any([init.signal, running.signal])
    : running.signal;
  const headers = new Headers(init?.headers);
  headers.set("Authorization", `Bearer ${token}`);
  // No redirect gets the token, wherever it leads, and no answer stays on disk.
  return { ...init, signal, headers, redirect: "error", cache: "no-store" };
}

/**
 * `fetch` for the API of this server. Adds the token if the user has entered one.
 *
 * Rejects with {@link AccessDeniedError} when the role of the caller does not allow
 * the action, and with an AbortError when the session ends before the answer.
 */
export async function apiFetch(
  input: string,
  init?: RequestInit,
): Promise<Response> {
  if (IS_DEMO) throw new Error("The demo sends no requests.");
  const path = apiPath(input);
  const mine = session;
  const response = await fetch(path, withToken(init, mine));
  const refusal = await refusalOf(response);
  // An answer to an ended session says nothing about the one that replaced it.
  if (session === mine) learnFrom(path, response, refusal);
  mine.running.signal.throwIfAborted();
  if (refusal?.error === "rbac_denied") throw new AccessDeniedError(refusal.message);
  return response;
}

function learnFrom(path: string, response: Response, refusal: Refusal | null): void {
  const signedIn = session.token !== null;
  if (response.ok) {
    if (OPEN_PATHS.has(path.split("?")[0])) return;
    if (state.kind !== "open" || state.signedIn !== signedIn)
      publish({ kind: "open", signedIn });
  } else if (refusal?.error === "authentication_required") {
    if (!refusal.tokenHelps) {
      if (state.kind !== "remote") endSession({ kind: "remote", signedIn: false });
    } else if (signedIn || state.kind !== "sign-in") {
      const notice = signedIn ? "refused" : null;
      endSession({ kind: "sign-in", signedIn: false, notice });
    }
  } else if (refusal?.error === "rbac_denied" && refusal.action === "read") {
    const { message } = refusal;
    if (state.kind === "denied" && state.message === message) return;
    changeListeners.forEach((listener) => listener());
    publish({ kind: "denied", signedIn, message });
  }
}

interface Refusal {
  error: string;
  action: unknown;
  message: string;
  /** The server names its provider in a 401 only when it has a token to compare with. */
  tokenHelps: boolean;
}

/** Read a 401 or 403 of this server. A proxy answers in a shape of its own, which gives null. */
async function refusalOf(response: Response): Promise<Refusal | null> {
  if (response.status !== 401 && response.status !== 403) return null;
  if (!response.headers.get("Content-Type")?.startsWith("application/json"))
    return null;
  try {
    const { detail, provider } = JSON.parse(await shortTextOf(response));
    if (typeof detail.error !== "string" || typeof detail.message !== "string")
      return null;
    return {
      error: detail.error,
      action: detail.action,
      message: detail.message,
      tokenHelps: typeof provider === "string",
    };
  } catch {
    return null;
  }
}

/** Read a copy of a short body. One that is long or never ends is cut off, so nobody waits for it. */
async function shortTextOf(response: Response): Promise<string> {
  const reader = response.clone().body?.getReader();
  if (!reader) return "";
  // The promise settles only when the caller is done with its own copy, so nobody awaits it.
  const stop = () => void reader.cancel().catch(() => {});
  const timer = setTimeout(stop, 2_000);
  const decoder = new TextDecoder();
  let text = "";
  try {
    while (text.length < 16_384) {
      const { value, done } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    clearTimeout(timer);
    stop();
  }
  return text;
}

// The back button can bring a frozen page back with all its data, also after a sign-out
// in the page that followed it. A frozen page therefore counts as a closed one.
window.addEventListener("pagehide", (event) => {
  if (event.persisted && session.token !== null)
    endSession({ kind: "sign-in", signedIn: false, notice: null });
});
