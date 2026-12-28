import { type FormEvent, useEffect, useRef, useState } from "react";

import { SessionScreen } from "@/components/session/SessionScreen";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { type SessionState, signIn } from "@/lib/http";
import { PROXY_RECIPE_URL, sendsInClear } from "@/lib/transport";

type Notice = Extract<SessionState, { kind: "sign-in" }>["notice"];

const REFUSED =
  "The server refused this token. The console has forgotten it. Check the token and enter it again.";
const SIGNED_OUT =
  "You are signed out. The console has forgotten the token and everything it had loaded.";
const MALFORMED =
  "This cannot be a token. Copy the one line in the token file, without line breaks.";
const UNREACHABLE =
  "The server did not answer. Check that it is running, then try again.";

/**
 * Ask for the API token.
 *
 * The field is uncontrolled, so the token is never in the state of a component. It
 * leaves the field as soon as the server has accepted or refused it.
 */
export function SignInForm({
  notice,
  exposed = sendsInClear(window.location),
}: {
  notice: Notice;
  exposed?: boolean;
}) {
  const field = useRef<HTMLInputElement>(null);
  const [checking, setChecking] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => field.current?.focus(), [notice]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const input = field.current;
    if (!input || checking) return;
    setChecking(true);
    setProblem(null);
    const outcome = await signIn(input.value);
    setChecking(false);
    if (outcome === "malformed") setProblem(MALFORMED);
    else if (outcome === "unreachable") setProblem(UNREACHABLE);
    else input.value = "";
    input.focus();
  };

  const wrong = problem ?? (notice === "refused" ? REFUSED : null);
  const message = checking
    ? null
    : (wrong ?? (notice === "signed-out" ? SIGNED_OUT : null));

  return (
    <SessionScreen title="Sign in to Evidentia">
      <p className="text-muted-foreground">
        This server asks for its API token. It is the line in the file that the
        operator named with <code className="kbd whitespace-nowrap">--auth-token-file</code> or{" "}
        <code className="kbd">EVIDENTIA_API_AUTH_TOKEN_FILE</code>.
      </p>
      {/* The field has no name and the method is post, so that the token stays out of
          the address even if the browser submits the form without this script. */}
      <form method="post" onSubmit={submit} className="space-y-3">
        <div className="space-y-2">
          <Label htmlFor="api-token">API token</Label>
          <Input
            ref={field}
            id="api-token"
            type="password"
            autoComplete="current-password"
            autoCapitalize="none"
            spellCheck={false}
            required
            aria-invalid={!checking && wrong !== null}
            aria-describedby="api-token-message api-token-hint"
          />
          <p id="api-token-hint" className="text-xs text-muted-foreground">
            The console keeps the token in memory only. If you reload or close
            this page, it forgets the token and asks again.
          </p>
        </div>
        <Button type="submit" className="w-full" aria-disabled={checking}>
          {checking ? "Checking…" : "Sign in"}
        </Button>
        {/* Always there with room for its text, so it is announced and nothing moves. */}
        <p
          id="api-token-message"
          role="alert"
          className={
            wrong
              ? "min-h-[3.25em] text-destructive"
              : "min-h-[3.25em] text-muted-foreground"
          }
        >
          {message}
        </p>
      </form>
      {exposed && (
        <div className="space-y-3 border-t border-border pt-4">
          <p>
            <strong className="font-semibold">
              The token crosses the network unencrypted.
            </strong>{" "}
            This page was not loaded over https, so anybody on the way can read
            the token. The documentation describes{" "}
            <a
              href={PROXY_RECIPE_URL}
              target="_blank"
              rel="noreferrer"
              className="text-primary underline underline-offset-2"
            >
              a proxy with TLS that signs people in
            </a>{" "}
            (docs/air-gapped.md).
          </p>
          <p>
            Some parts of the console need https or localhost, because the
            browser checks no digests on a page like this one: the catalogs
            au-ism and cisa-scuba, an imported BSI catalog, SCAP and Release
            cadence.
          </p>
        </div>
      )}
    </SessionScreen>
  );
}
