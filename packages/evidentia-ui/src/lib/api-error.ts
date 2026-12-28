export class ApiError extends Error {
  public readonly status: number;
  public readonly payload: unknown;

  constructor(message: string, status: number, payload: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

/** The role of the caller does not allow the action. The message is the server's own. */
export class AccessDeniedError extends ApiError {
  constructor(message: string) {
    super(message, 403, null);
    // Several pages show String(error), so this is the start of a sentence for the user.
    this.name = "Not allowed";
  }
}

/** Return what the server said about a denied action, or null for any other failure. */
export function deniedMessage(error: unknown): string | null {
  return error instanceof AccessDeniedError ? error.message : null;
}

/**
 * Pull the human-readable message out of an API error body.
 *
 * Deliberate 4xx/5xx responses carry the structured
 * `{detail: {error, ..., message}}` shape (2026-07-06 error-shape
 * convergence, see `evidentia_api.errors`); the legacy
 * `{detail: string}` shape is still accepted for robustness. Returns
 * `undefined` for anything else (e.g. Pydantic 422 array details) so
 * callers keep their own fallback.
 */
export function extractApiErrorMessage(payload: unknown): string | undefined {
  if (!payload || typeof payload !== "object" || !("detail" in payload)) {
    return undefined;
  }
  const detail = (payload as { detail: unknown }).detail;
  if (typeof detail === "string") return detail;
  if (
    detail &&
    typeof detail === "object" &&
    "message" in detail &&
    typeof (detail as { message: unknown }).message === "string"
  ) {
    return (detail as { message: string }).message;
  }
  return undefined;
}
