import { useQuery } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";

import { api } from "@/lib/api";
import { isLoopbackHost } from "@/lib/transport";

/**
 * Says who can use a server without a token, and what this session may do.
 *
 * `loopback_role` is there only for a caller that the server takes for a local one.
 * With a token, or with a login in front of the API, there is nothing to say. Shares
 * the `["health"]` query with AppLayout, so it adds no request.
 *
 * The page's own host shows what the server cannot see: under any other name than a
 * loopback one, a proxy in between makes its visitors look like local programs.
 */
export function SecurityPostureBanner({
  hostname = window.location.hostname,
}: {
  hostname?: string;
}) {
  const { data: health } = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
    refetchInterval: 30_000,
  });
  const role = health?.loopback_role;
  if (!health || health.auth_configured || !role) return null;

  return (
    <div
      role="status"
      className="flex items-start gap-2 border-b border-[hsl(var(--primary)/0.45)] bg-[hsl(var(--primary)/0.1)] px-8 py-2 text-[0.78rem] leading-snug text-foreground"
    >
      <ShieldAlert
        className="mt-0.5 h-4 w-4 shrink-0 text-[hsl(var(--primary))]"
        aria-hidden
      />
      {isLoopbackHost(hostname) ? (
        <span>
          No API token is set, so only this computer can use this server. Role of
          this session: <strong className="font-semibold">{role}</strong>.
        </span>
      ) : (
        <span>
          <strong className="font-semibold">
            Everybody who can reach {hostname} has the role {role} here.
          </strong>{" "}
          A proxy hides from the server who they are. Set a token with{" "}
          <code className="kbd">--auth-token-file</code>.
        </span>
      )}
    </div>
  );
}
