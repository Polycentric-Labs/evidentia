import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect, useRef, useState } from "react";

import { SessionScreen } from "@/components/session/SessionScreen";
import { SignInForm } from "@/components/session/SignInForm";
import { Button } from "@/components/ui/button";
import { useSession } from "@/hooks/use-session";
import { api } from "@/lib/api";
import { IS_DEMO } from "@/lib/demo";
import { checkSession, onSessionChange, signOut } from "@/lib/http";
import { useWizardStore } from "@/lib/wizard-store";

/**
 * Show the console, or what stands between this browser and it.
 *
 * The answers of the data routes decide, see `SessionState` in `@/lib/http`. The
 * demo build has no server and therefore no gate.
 */
export function SessionGate({ children }: { children: ReactNode }) {
  return IS_DEMO ? children : <Gate>{children}</Gate>;
}

function Gate({ children }: { children: ReactNode }) {
  const session = useSession();
  const queryClient = useQueryClient();

  useEffect(
    () =>
      onSessionChange(() => {
        queryClient.clear();
        useWizardStore.getState().reset();
      }),
    [queryClient],
  );

  switch (session.kind) {
    case "sign-in":
      return <SignInForm notice={session.notice} />;
    case "remote":
      return <OnlyLocal />;
    case "denied":
      return <Denied message={session.message} signedIn={session.signedIn} />;
    default:
      return <FirstAnswers>{children}</FirstAnswers>;
  }
}

/**
 * Wait for the two answers that the layout is built from before showing the pages.
 *
 * One comes from a data route, so a browser that has to sign in never sees a page
 * fail first. The other decides about the banner, which would push the page down if
 * it came later. A server that is down answers neither, and the pages then say so.
 */
function FirstAnswers({ children }: { children: ReactNode }) {
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
  });
  const llm = useQuery({
    queryKey: ["llm-status"],
    queryFn: () => api.llmStatus(),
    staleTime: 60_000,
  });
  const [ready, setReady] = useState(false);
  const answered = [health, llm].every(
    (query) => !query.isPending || query.failureCount > 0,
  );
  if (answered && !ready) setReady(true);

  if (ready || answered) return children;
  return (
    <div
      role="status"
      className="grid min-h-screen place-items-center bg-background text-sm text-muted-foreground"
    >
      Loading…
    </div>
  );
}

function OnlyLocal() {
  const title = useFocusOnMount();
  return (
    <SessionScreen
      title="This server answers only its own computer"
      titleRef={title}
    >
      <p>
        No API token is set on the server, so it refuses every browser that it
        does not recognize as running on the same computer. A container counts as
        a computer of its own. No token that you could enter here would help.
      </p>
      <p>
        The operator can let this browser in. Start the server with{" "}
        <code className="kbd whitespace-nowrap">--auth-token-file</code>, or set{" "}
        <code className="kbd">EVIDENTIA_API_AUTH_TOKEN_FILE</code>, and this page
        will ask for the token.
      </p>
      <p className="text-muted-foreground">
        If the server runs on this computer, open the console under{" "}
        <code className="kbd">localhost</code> or{" "}
        <code className="kbd">127.0.0.1</code> instead of the address you used.
      </p>
      <Button onClick={() => void checkSession()}>Try again</Button>
    </SessionScreen>
  );
}

function Denied({ message, signedIn }: { message: string; signedIn: boolean }) {
  const title = useFocusOnMount();
  return (
    <SessionScreen title="You may not read anything here" titleRef={title}>
      <p>The server says:</p>
      <p className="border-l-2 border-border-strong pl-3">{message}</p>
      <div className="flex gap-2">
        <Button onClick={() => void checkSession()}>Try again</Button>
        {signedIn && (
          <Button variant="outline" onClick={signOut}>
            Sign out
          </Button>
        )}
      </div>
    </SessionScreen>
  );
}

/** Move the focus to what replaced the page, so that a screen reader starts there. */
function useFocusOnMount() {
  const target = useRef<HTMLHeadingElement>(null);
  useEffect(() => target.current?.focus(), []);
  return target;
}
