/**
 * The reason that a page gives where it cannot check a digest.
 *
 * A browser offers `crypto.subtle` only to a page that came over https or from this
 * computer. Without this message the console would blame the data.
 */
export const DIGESTS_UNAVAILABLE =
  "The browser lets the console check digests only on a page that came over https or from localhost.";

export class DigestUnavailableError extends Error {
  constructor() {
    super(DIGESTS_UNAVAILABLE);
    this.name = "DigestUnavailableError";
  }
}

export function digestsAvailable(): boolean {
  // The type says that it is always there.
  const { subtle }: { subtle?: SubtleCrypto } = globalThis.crypto;
  return subtle !== undefined;
}

export function requireDigests(): void {
  if (!digestsAvailable()) throw new DigestUnavailableError();
}
